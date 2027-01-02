import assert from 'node:assert/strict';
import { after, beforeEach, mock, test } from 'node:test';

// ---------------------------------------------------------------------------
// Module mocks. Certificate validation needs real X509 chains, so replace the
// ClientCertificate collaborator with a controllable fake. mqtt-packet stays
// real: the assertions inspect the actual bytes written to the socket.
// ---------------------------------------------------------------------------

const logs = [];
const errorLogs = [];
mock.method(console, 'log', (...args) => logs.push(args));
mock.method(console, 'error', (...args) => errorLogs.push(args));

const certificateState = {
    certArgs: null,
    isValid: true,
    pubKeyHash: ['hash-1', 'hash-2', 'hash-3', 'hash-4'],
    verified: new Set(['hash-2']),
    challenges: null,
    aclExtensionJson: null,
    aclExtensionError: null,
    spaceBinding: undefined,
    checkPendingChallenge: false,
};

class FakeClientCertificate {
    constructor(clientCert, clientId, collector) {
        certificateState.certArgs = { clientCert, clientId };
        this.clientId = clientId;
        this.collector = collector;
    }

    isValid() {
        return certificateState.isValid;
    }

    getPublicKeyHash() {
        return certificateState.pubKeyHash;
    }

    verifySignature(challenges) {
        certificateState.challenges = challenges;
        if (!certificateState.checkPendingChallenge) {
            return certificateState.verified;
        }
        const verified = new Set();
        for (const challenge of challenges) {
            if (
                certificateState.verified.has(challenge.keyAddress) &&
                this.collector?.hasChallenge(this.clientId, challenge.data?.challenge)
            ) {
                verified.add(challenge.keyAddress);
            }
        }
        return verified;
    }

    getAclExtensionJson() {
        if (certificateState.aclExtensionError) {
            throw certificateState.aclExtensionError;
        }
        return certificateState.aclExtensionJson;
    }

    getSpaceBinding() {
        if (certificateState.spaceBinding !== undefined) {
            return certificateState.spaceBinding;
        }
        const hashes = certificateState.pubKeyHash;
        if (!Array.isArray(hashes) || hashes.length < 4) return null;
        return {
            T: hashes[hashes.length - 3],
            I: hashes[hashes.length - 2],
            L: hashes[hashes.length - 1],
            verified: true,
        };
    }
}

mock.module('../client_certificate_.mjs', {
    exports: { ClientCertificate: FakeClientCertificate },
});

const mqttPacket = (await import('mqtt-packet')).default;
const { ClientSession } = await import('../client_session.mjs');
const { ClientCollector } = await import('../client_collect.mjs');
const { ClientAcl } = await import('../client_acl.mjs');
const { ClientTopic } = await import('../client_topics.mjs');
const { defaultBrokerState } = await import('../broker_state.mjs');

after(() => mock.restoreAll());

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const REASON_SUCCESS = 0x00;
const REASON_CONTINUE_AUTH = 0x18;
const REASON_NOT_AUTHORIZED = 0x87;

let testSequence = 0;
function topic(name = 'topic') {
    testSequence += 1;
    return `test${testSequence}/${name}`;
}

function createSocket() {
    return {
        clientId: undefined,
        writes: [],
        ended: false,
        write(chunk) {
            this.writes.push(Buffer.from(chunk));
            return true;
        },
        end() {
            this.ended = true;
        },
    };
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

function onlyPacket(socket) {
    assert.equal(socket.writes.length, 1, 'expected exactly one written packet');
    return parsePacket(socket.writes[0]);
}

function authenticatedSession(acl = [{ topic: '#', action: 'all' }], clientId = 'client-1') {
    const socket = createSocket();
    socket.clientId = clientId;
    const session = new ClientSession(socket);
    session.internal.acl = new ClientAcl();
    session.internal.acl.addAcl(clientId, acl);
    return { session, socket };
}

function connect(session, packet) {
    session.handlePacket(session.socket, { cmd: 'connect', ...packet });
    return session.socket;
}

function authData(overrides = {}) {
    return {
        cert: 'CLIENT-CERT-PEM',
        challenges: [
            {
                data: { challenge: 'challenge-1', timeStamp: '2026-01-01T00:00:00.000Z' },
                signature: 'c2lnbmF0dXJl',
                algorithm: 'SHA256',
                keyAddress: 'hash-2',
            },
        ],
        ...overrides,
    };
}

beforeEach(() => {
    defaultBrokerState.clear();
    certificateState.certArgs = null;
    certificateState.isValid = true;
    certificateState.pubKeyHash = ['hash-1', 'hash-2', 'hash-3', 'hash-4'];
    certificateState.verified = new Set(['hash-2']);
    certificateState.challenges = null;
    certificateState.aclExtensionJson = null;
    certificateState.aclExtensionError = null;
    certificateState.spaceBinding = undefined;
    certificateState.checkPendingChallenge = false;
    logs.length = 0;
    errorLogs.length = 0;
});

// ---------------------------------------------------------------------------
// CONNECT / AUTH
// ---------------------------------------------------------------------------

test('CONNECT registers the client, stores a challenge and replies with AUTH 0x18', () => {
    const session = new ClientSession(createSocket());

    const socket = connect(session, {
        clientId: 'client-1',
        properties: { userProperties: { space: 'space-a' } },
    });

    assert.match(socket.clientId, /^client-1_broker_/);
    assert.equal(session.internal.collect.getClient(socket.clientId), session);

    const challenge = session.internal.collect.getChallenge(socket.clientId);
    assert.equal(typeof challenge, 'string');

    const auth = onlyPacket(socket);
    assert.equal(auth.cmd, 'auth');
    assert.equal(auth.reasonCode, REASON_CONTINUE_AUTH);
    assert.equal(auth.properties.authenticationMethod, 'certchain');
    assert.equal(auth.properties.authenticationData.toString(), challenge);
});

test('CONNECT without a client id generates one', () => {
    const session = new ClientSession(createSocket());

    const socket = connect(session, {});

    assert.match(socket.clientId, /^client_.+_broker_/);
    assert.equal(session.internal.collect.hasClient(socket.clientId), true);
});

test('AUTH with an unsupported authentication method is rejected', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: { authenticationMethod: 'plain', authenticationData: '{}' },
    });

    const connack = onlyPacket(socket);
    assert.equal(connack.cmd, 'connack');
    assert.equal(connack.reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
});

test('AUTH without authentication data is rejected', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: { authenticationMethod: 'certchain' },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
});

test('AUTH with invalid JSON is rejected', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: { authenticationMethod: 'certchain', authenticationData: '{not-json' },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
});

test('CONNECT with a will is rejected because wills are not supported', () => {
    const session = new ClientSession(createSocket());

    const socket = connect(session, {
        clientId: 'client-will',
        will: {
            topic: 'will/topic',
            payload: Buffer.from('bye'),
            qos: 0,
            retain: false,
        },
    });

    const connack = onlyPacket(socket);
    assert.equal(connack.cmd, 'connack');
    assert.notEqual(connack.reasonCode, REASON_SUCCESS);
    assert.equal(socket.ended, true);
    assert.equal(session.internal.collect.hasClient(socket.clientId), false);
});

test('AUTH with an invalid certificate chain is rejected', () => {
    certificateState.isValid = false;
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(authData()),
        },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(certificateState.certArgs.clientId, 'client-1');
});

test('AUTH rejects a certificate chain without a valid T->I->L role binding', () => {
    certificateState.spaceBinding = null;
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(authData()),
        },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
    assert.equal(certificateState.challenges, null);
});

test('AUTH rejects a T/I/L binding that does not match the chain hashes', () => {
    certificateState.spaceBinding = {
        T: 'hash-3',
        I: 'hash-2',
        L: 'hash-4',
        verified: true,
    };
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(authData()),
        },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
    assert.equal(certificateState.challenges, null);
});

test('AUTH with an empty verified-challenge set is rejected', () => {
    // Regression: handleAuth() used to check `challengeHash.length === 0`,
    // but verifySignature() returns a Set (which has .size, not .length), so
    // an empty verified set was accepted with read ACLs.
    certificateState.verified = new Set();
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(authData()),
        },
    });

    const connack = onlyPacket(socket);
    assert.equal(connack.cmd, 'connack');
    assert.equal(connack.reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
    assert.equal(session.internal.acl.getAcl('client-1'), undefined);
});

test('AUTH with missing or empty challenges is rejected without calling verifySignature', () => {
    for (const challenges of [undefined, [], 'not-an-array']) {
        const socket = createSocket();
        socket.clientId = 'client-1';
        const session = new ClientSession(socket);

        session.handlePacket(socket, {
            cmd: 'auth',
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: JSON.stringify(authData({ challenges })),
            },
        });

        assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
        assert.equal(certificateState.challenges, null);
    }
});

test('AUTH with a valid chain and signature returns CONNACK with the default ACL when no extension is present', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const payload = authData();

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(payload),
        },
    });

    assert.deepEqual(certificateState.certArgs, {
        clientCert: 'CLIENT-CERT-PEM',
        clientId: 'client-1',
    });
    assert.deepEqual(certificateState.challenges, payload.challenges);

    const connack = onlyPacket(socket);
    assert.equal(connack.cmd, 'connack');
    assert.equal(connack.reasonCode, REASON_SUCCESS);
    assert.equal(socket.ended, false);
    assert.equal(connack.properties.maximumQoS, 0);
    assert.equal(connack.properties.retainAvailable, false);

    const acl = JSON.parse(connack.properties.userProperties.acl);
    assert.deepEqual(acl, [
        { topic: 'hash-2/#', action: 'read' },
        { topic: 'hash-2/hash-3/#', action: 'read' },
        { topic: 'hash-2/hash-3/hash-4/#', action: 'all' },
    ]);
    assert.deepEqual(session.internal.acl.getAcl('client-1'), acl);
});

test('AUTH without a certificate ACL extension applies default sub {T}/# and pub {T}/{I}/{L}/#', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'default-top';
    const I = 'default-inter';
    const L = 'default-leaf';
    certificateState.pubKeyHash = ['default-root', T, I, L];
    certificateState.verified = new Set([L]);

    assert.equal(authenticate(session, socket).reasonCode, REASON_SUCCESS);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 31,
        subscriptions: [
            { topic: `${T}/#`, qos: 1 },
            { topic: 'other-space/#', qos: 1 },
        ],
    });
    assert.deepEqual(onlyPacket(socket).granted, [0, REASON_NOT_AUTHORIZED]);
    socket.writes.length = 0;

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/ok`,
        payload: Buffer.from('ok'),
        qos: 1,
        messageId: 32,
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS);
    socket.writes.length = 0;

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/denied`,
        payload: Buffer.from('no'),
        qos: 1,
        messageId: 33,
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
});

test('AUTH accepts authenticationData as a Buffer', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: Buffer.from(JSON.stringify(authData())),
        },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS);
});

test('AUTH accepts the certificate under every supported alias', () => {
    for (const alias of ['cert', 'certificate', 'chain', 'certChain']) {
        const socket = createSocket();
        socket.clientId = `client-${alias}`;
        const session = new ClientSession(socket);
        const payload = authData({ cert: undefined, [alias]: `PEM-${alias}` });

        session.handlePacket(socket, {
            cmd: 'auth',
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: JSON.stringify(payload),
            },
        });

        assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS, alias);
        assert.equal(certificateState.certArgs.clientCert, `PEM-${alias}`);
    }
});

function authenticate(session, socket) {
    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(authData()),
        },
    });
    const connack = onlyPacket(socket);
    socket.writes.length = 0;
    return connack;
}

test('AUTH consumes the challenge nonce and rejects a replay', () => {
    certificateState.checkPendingChallenge = true;
    const session = new ClientSession(createSocket());
    const socket = connect(session, { clientId: 'replay-client' });
    const challenge = session.internal.collect.getChallenge(socket.clientId);
    assert.equal(typeof challenge, 'string');
    assert.equal(onlyPacket(socket).cmd, 'auth');
    socket.writes.length = 0;

    const payload = authData({
        challenges: [
            {
                ...authData().challenges[0],
                data: { challenge, timeStamp: '2026-01-01T00:00:00.000Z' },
            },
        ],
    });
    const authPacket = {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify(payload),
        },
    };

    session.handlePacket(socket, authPacket);
    assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS);
    assert.equal(session.internal.collect.getChallenge(socket.clientId), undefined);
    socket.writes.length = 0;

    // After initial auth completes, a replayed cert-auth AUTH is treated as a
    // post-auth refresh attempt and must fail without granting access.
    session.handlePacket(socket, authPacket);
    const replayResponse = onlyPacket(socket);
    assert.equal(replayResponse.cmd, 'disconnect');
    assert.equal(replayResponse.reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
});


test('AUTH 0x19 re-authentication refreshes permissions with a valid delegation token', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    certificateState.verified = new Set([T, I, L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: [`{T}/#`],
        sub: [`{T}/#`],
        delegation: { allowed: true, scope: `{T}/{I}/#`, maxTtlSeconds: 300 }
    });

    const connack = authenticate(session, socket);
    assert.equal(connack.reasonCode, REASON_SUCCESS);

    const nowSec = Math.floor(Date.now() / 1000);
    const token = {
        space: T,
        exp: nowSec + 120,
        pub: [`${T}/${I}/${L}/cmd/#`],
        sub: [`${T}/${I}/status/#`],
    };

    session.handlePacket(socket, {
        cmd: 'auth',
        reasonCode: 0x19,
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify({ delegationToken: token }),
        },
    });

    const authResp = onlyPacket(socket);
    assert.equal(authResp.cmd, 'auth');
    assert.equal(authResp.reasonCode, REASON_SUCCESS);
    const acl = JSON.parse(authResp.properties.userProperties.acl);
    assert.ok(acl.some((e) => e.topic === `${T}/${I}/status/#` && e.action === 'read'));
    assert.ok(acl.some((e) => e.topic === `${T}/${I}/${L}/cmd/#` && e.action === 'write'));
    assert.equal(acl.some((e) => e.topic === `${T}/#`), false);
    socket.writes.length = 0;

    // narrowed publish allowed
    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/cmd/go`,
        payload: Buffer.from('ok'),
        qos: 1,
        messageId: 101,
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS);
    socket.writes.length = 0;

    // publish outside delegated scope denied
    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/other`,
        payload: Buffer.from('no'),
        qos: 1,
        messageId: 102,
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    socket.writes.length = 0;

    // subscribe narrowed
    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 103,
        subscriptions: [
            { topic: `${T}/${I}/status/+`, qos: 0 },
            { topic: `${T}/other/#`, qos: 0 },
        ],
    });
    const suback = onlyPacket(socket);
    assert.deepEqual(suback.granted, [0, REASON_NOT_AUTHORIZED]);
});

test('AUTH 0x19 delegation refresh rejects missing/invalid/expired tokens', () => {
    const mk = () => {
        const socket = createSocket();
        socket.clientId = 'client-1';
        const session = new ClientSession(socket);
        const T = 'hash-2';
        const I = 'hash-3';
        const L = 'hash-4';
        certificateState.verified = new Set([T, I, L]);
        certificateState.aclExtensionJson = JSON.stringify({
            version: 1,
            type: 'ceiling',
            namespace: '{T}',
            pub: [`{T}/#`],
            sub: [`{T}/#`],
            delegation: { allowed: true, scope: `{T}/{I}/#`, maxTtlSeconds: 60 }
        });
        const connack = authenticate(session, socket);
        assert.equal(connack.reasonCode, REASON_SUCCESS);
        return { socket, session, T, I, L };
    };

    // missing token
    {
        const { socket, session } = mk();
        session.handlePacket(socket, {
            cmd: 'auth',
            reasonCode: 0x19,
            properties: { authenticationMethod: 'certchain', authenticationData: JSON.stringify({}) },
        });
        const resp = onlyPacket(socket);
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
    }

    // expired token
    {
        const { socket, session, T, I, L } = mk();
        session.handlePacket(socket, {
            cmd: 'auth',
            reasonCode: 0x19,
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: JSON.stringify({ delegationToken: { space: T, exp: Math.floor(Date.now()/1000) - 10, pub: [`${T}/${I}/${L}/#`] } }),
            },
        });
        const resp = onlyPacket(socket);
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
    }

    // ttl exceeds policy
    {
        const { socket, session, T, I, L } = mk();
        session.handlePacket(socket, {
            cmd: 'auth',
            reasonCode: 0x19,
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: JSON.stringify({ delegationToken: { space: T, exp: Math.floor(Date.now()/1000) + 3600, pub: [`${T}/${I}/${L}/#`] } }),
            },
        });
        const resp = onlyPacket(socket);
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
    }

    // outside cert ACL / namespace mismatch
    {
        const { socket, session, T } = mk();
        session.handlePacket(socket, {
            cmd: 'auth',
            reasonCode: 0x19,
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: JSON.stringify({ delegationToken: { space: 'other-space', exp: Math.floor(Date.now()/1000) + 30, sub: ['other-space/#'] } }),
            },
        });
        const resp = onlyPacket(socket);
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
    }
});

test('delegation not allowed by certificate policy is rejected', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    certificateState.verified = new Set([T, I, L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: [`{T}/#`],
        sub: [`{T}/#`],
        delegation: { allowed: false }
    });
    authenticate(session, socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        reasonCode: 0x19,
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify({ delegationToken: { space: T, exp: Math.floor(Date.now()/1000) + 30, sub: [`${T}/#`] } }),
        },
    });
    const resp = onlyPacket(socket);
    assert.equal(resp.cmd, 'disconnect');
    assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
});

test('expired delegated access is reclaimed on publish/subscribe', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    certificateState.verified = new Set([T, I, L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: [`{T}/#`],
        sub: [`{T}/#`],
        delegation: { allowed: true, scope: `{T}/{I}/#`, maxTtlSeconds: 300 }
    });
    authenticate(session, socket);

    session.handlePacket(socket, {
        cmd: 'auth',
        reasonCode: 0x19,
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify({ delegationToken: { space: T, exp: Math.floor(Date.now()/1000) + 5, pub: [`${T}/${I}/${L}/cmd/#`] } }),
        },
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_SUCCESS);
    socket.writes.length = 0;

    // Force expiry
    const policy = session.internal.access.get(socket.clientId);
    policy.delegationToken.exp = Math.floor(Date.now()/1000) - 1;
    session.internal.access.set(socket.clientId, policy);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/cmd/go`,
        payload: Buffer.from('late'),
        qos: 1,
        messageId: 201,
    });
    const resp = onlyPacket(socket);
    assert.equal(resp.cmd, 'disconnect');
    assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(session.internal.access.has(socket.clientId), false);
    assert.equal(session.internal.acl.getAcl(socket.clientId), undefined);
});

function setupLeafOnlyDelegationSession({ delegationScope = '{T}/{I}/#', certSub = ['{T}/#'] } = {}) {
    const socket = createSocket();
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    // Only the Leaf key signed the challenge: initial layer pub is {T}/{I}/{L}/#.
    certificateState.verified = new Set([L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: ['{T}/{I}/{L}/#'],
        sub: certSub,
        delegation: { allowed: true, scope: delegationScope, maxTtlSeconds: 300 }
    });
    const connack = authenticate(session, socket);
    assert.equal(connack.reasonCode, REASON_SUCCESS);

    // Baseline sanity: Leaf-only session cannot publish outside {T}/{I}/{L}/# yet.
    session.handlePacket(socket, {
        cmd: 'publish', topic: `${T}/${I}/line1/status`, payload: Buffer.from('x'), qos: 1, messageId: 1,
    });
    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    socket.writes.length = 0;
    return { session, socket, T, I, L };
}

function sendDelegationAuth(session, socket, token) {
    session.handlePacket(socket, {
        cmd: 'auth',
        reasonCode: 0x19,
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify({ delegationToken: token }),
        },
    });
    const resp = onlyPacket(socket);
    socket.writes.length = 0;
    return resp;
}

function publishReason(session, socket, topic) {
    session.handlePacket(socket, {
        cmd: 'publish', topic, payload: Buffer.from('x'), qos: 1, messageId: 7,
    });
    const resp = onlyPacket(socket);
    socket.writes.length = 0;
    return resp.reasonCode;
}

test('AUTH 0x19 elevates a Leaf-only session to {T}/{I}/# temporary publish ACL', () => {
    const { session, socket, T, I, L } = setupLeafOnlyDelegationSession();
    const nowSec = Math.floor(Date.now() / 1000);

    // Whitepaper `scope` string field (no pub array needed).
    const resp = sendDelegationAuth(session, socket, {
        space: T,
        scope: `${T}/${I}/#`,
        exp: nowSec + 120,
    });
    assert.equal(resp.cmd, 'auth');
    assert.equal(resp.reasonCode, REASON_SUCCESS);
    assert.equal(socket.ended, false);
    assert.equal(resp.properties.userProperties.aclSource, 'delegation');
    const acl = JSON.parse(resp.properties.userProperties.acl);
    assert.ok(acl.some((e) => e.topic === `${T}/${I}/#` && (e.action === 'write' || e.action === 'all')));
    assert.ok(!acl.some((e) => e.topic === `${T}/#` && (e.action === 'write' || e.action === 'all')));

    // Elevated: can publish anywhere under {T}/{I}/#, including sibling leaves.
    assert.equal(publishReason(session, socket, `${T}/${I}/line1/status`), REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/${L}/own`), REASON_SUCCESS);
    // Never above {T}/{I}/# or into another I subtree.
    assert.equal(publishReason(session, socket, `${T}/top-only`), REASON_NOT_AUTHORIZED);
    assert.equal(publishReason(session, socket, `${T}/other-intermediate/x`), REASON_NOT_AUTHORIZED);
    assert.equal(publishReason(session, socket, `other-space/${I}/x`), REASON_NOT_AUTHORIZED);

    // Omitting `sub` preserves base certificate subscription ACL (not wiped).
    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 50,
        subscriptions: [{ topic: `${T}/telemetry`, qos: 0 }, { topic: 'other-space/#', qos: 0 }],
    });
    assert.deepEqual(onlyPacket(socket).granted, [REASON_SUCCESS, REASON_NOT_AUTHORIZED]);
    socket.writes.length = 0;

    // Subsequent 0x19 can narrow, then widen again within delegation scope.
    const narrow = sendDelegationAuth(session, socket, {
        scope: `${T}/${I}/line1/#`,
        exp: nowSec + 120,
    });
    assert.equal(narrow.reasonCode, REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/line1/a`), REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/line2/a`), REASON_NOT_AUTHORIZED);

    const widenAgain = sendDelegationAuth(session, socket, {
        pub: [`${T}/${I}/#`],
        exp: nowSec + 120,
    });
    assert.equal(widenAgain.reasonCode, REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/line2/a`), REASON_SUCCESS);
});

test('AUTH 0x19 honors a narrower certificate delegation.scope policy', () => {
    const { session, socket, T, I } = setupLeafOnlyDelegationSession({
        delegationScope: '{T}/{I}/shared/#',
    });
    const nowSec = Math.floor(Date.now() / 1000);

    const ok = sendDelegationAuth(session, socket, {
        scope: `${T}/${I}/shared/#`,
        exp: nowSec + 120,
    });
    assert.equal(ok.reasonCode, REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/shared/a`), REASON_SUCCESS);
    assert.equal(publishReason(session, socket, `${T}/${I}/line1/b`), REASON_NOT_AUTHORIZED);

    // Requesting broader than delegation.scope must be rejected and disconnect.
    const broad = sendDelegationAuth(session, socket, {
        scope: `${T}/${I}/#`,
        exp: nowSec + 120,
    });
    assert.equal(broad.cmd, 'disconnect');
    assert.equal(broad.reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(socket.ended, true);
});

test('AUTH 0x19 rejects out-of-scope, malformed, or cross-space publish scopes', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const badScopes = (T, I) => [
        { scope: `${T}/#`, exp: nowSec + 60 },                       // Top-level scope
        { scope: `${T}/other-inter/x`, exp: nowSec + 60 },            // Sibling I subtree
        { scope: 'other-space/x/#', exp: nowSec + 60 },               // Cross Space
        { scope: `${T}/${I}/#/${'nested'}`, exp: nowSec + 60 },       // Invalid # position
        { scope: `${T}/${I}/bad+level`, exp: nowSec + 60 },           // Invalid + position
    ];

    for (const token of badScopes('hash-2', 'hash-3')) {
        const { session, socket } = setupLeafOnlyDelegationSession();
        const resp = sendDelegationAuth(session, socket, token);
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
        assert.equal(socket.ended, true);
    }

    // Explicit sub outside certificate sub ceiling is also rejected.
    {
        const { session, socket, T } = setupLeafOnlyDelegationSession({ certSub: ['hash-2/hash-3/#'] });
        const resp = sendDelegationAuth(session, socket, {
            sub: [`${T}/#`],
            exp: nowSec + 60,
        });
        assert.equal(resp.cmd, 'disconnect');
        assert.equal(resp.reasonCode, REASON_NOT_AUTHORIZED);
        assert.equal(socket.ended, true);
    }
});

test('A failed AUTH attempt also consumes the pending challenge', () => {
    const session = new ClientSession(createSocket());
    const socket = connect(session, { clientId: 'failed-auth-client' });
    assert.equal(typeof session.internal.collect.getChallenge(socket.clientId), 'string');
    socket.writes.length = 0;

    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: '{not-json',
        },
    });

    assert.equal(onlyPacket(socket).reasonCode, REASON_NOT_AUTHORIZED);
    assert.equal(session.internal.collect.getChallenge(socket.clientId), undefined);
});

test('AUTH enforces a certificate-embedded sub ACL on SUBSCRIBE', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    certificateState.verified = new Set(['hash-4']);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: ['{T}/{I}/{L}/#'],
        sub: [`{T}/{I}/#`],
    });

    const connack = authenticate(session, socket);
    assert.equal(connack.reasonCode, REASON_SUCCESS);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 21,
        subscriptions: [
            { topic: `${T}/${I}/a`, qos: 1 },
            { topic: `${T}/other`, qos: 1 },
            { topic: `${T}/#`, qos: 1 },
        ],
    });

    const suback = onlyPacket(socket);
    assert.deepEqual(suback.granted, [0, REASON_NOT_AUTHORIZED, REASON_NOT_AUTHORIZED]);
    assert.deepEqual(session.internal.topics.getSubscriptions(`${T}/${I}/a`), ['client-1']);
    assert.deepEqual(session.internal.topics.getSubscriptions(`${T}/other`), []);
});

test('AUTH defaults embedded subscription to {T}/# when sub is absent', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    certificateState.verified = new Set(['hash-4']);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{{top}}',
        pub: ['{{top}}/{{intermediate}}/{{leaf}}/#'],
    });

    assert.equal(authenticate(session, socket).reasonCode, REASON_SUCCESS);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 22,
        subscriptions: [
            { topic: `${T}/anything/deep`, qos: 0 },
            { topic: 'other-space/#', qos: 0 },
        ],
    });

    assert.deepEqual(onlyPacket(socket).granted, [0, REASON_NOT_AUTHORIZED]);
});

test('AUTH embedded pub ACL narrows PUBLISH but cannot exceed the layer ceiling', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    certificateState.verified = new Set([L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        // Narrower than the layer ceiling for the leaf path.
        pub: [`{T}/{I}/{L}/allowed/#`],
        sub: [`{T}/#`],
    });

    assert.equal(authenticate(session, socket).reasonCode, REASON_SUCCESS);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/allowed/x`,
        payload: Buffer.from('ok'),
        qos: 1,
        messageId: 23,
    });
    let ack = onlyPacket(socket);
    assert.equal(ack.reasonCode, REASON_SUCCESS);
    socket.writes.length = 0;

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/denied`,
        payload: Buffer.from('no'),
        qos: 1,
        messageId: 24,
    });
    ack = onlyPacket(socket);
    assert.equal(ack.reasonCode, REASON_NOT_AUTHORIZED);
    socket.writes.length = 0;

    // A broad cert pub rule must still be bounded by the leaf layer ceiling.
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: [`{T}/#`],
        sub: [`{T}/#`],
    });
    const socket2 = createSocket();
    socket2.clientId = 'client-2';
    const session2 = new ClientSession(socket2);
    assert.equal(authenticate(session2, socket2).reasonCode, REASON_SUCCESS);

    session2.handlePacket(socket2, {
        cmd: 'publish',
        topic: `${T}/outside-leaf`,
        payload: Buffer.from('no'),
        qos: 1,
        messageId: 25,
    });
    assert.equal(onlyPacket(socket2).reasonCode, REASON_NOT_AUTHORIZED);
    socket2.writes.length = 0;

    session2.handlePacket(socket2, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/inside`,
        payload: Buffer.from('yes'),
        qos: 1,
        messageId: 26,
    });
    assert.equal(onlyPacket(socket2).reasonCode, REASON_SUCCESS);
});

test('AUTH returns the effective ACL from the certificate extension in CONNACK', () => {
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const T = 'hash-2';
    const I = 'hash-3';
    const L = 'hash-4';
    certificateState.verified = new Set([L]);
    certificateState.aclExtensionJson = JSON.stringify({
        version: 1,
        type: 'ceiling',
        namespace: '{T}',
        pub: [`{T}/{I}/${L}/#`],
        sub: [`{T}/${I}/#`],
    });

    const connack = authenticate(session, socket);
    const acl = JSON.parse(connack.properties.userProperties.acl);
    assert.ok(acl.some((e) => e.topic === `${T}/${I}/#` && e.action === 'read'));
    assert.ok(acl.some((e) => e.topic === `${T}/${I}/${L}/#` && e.action === 'all'));
});

test('AUTH falls back to the default ACL when an embedded ACL extension is unreadable or invalid', () => {
    const errorCases = [
        '{not-json',
        JSON.stringify({ version: 1, type: 'ceiling', namespace: '{T}', sub: ['other/#'] }),
        JSON.stringify({ version: 1, type: 'ceiling', namespace: '{I}' }),
        JSON.stringify({ version: 2, type: 'ceiling', namespace: '{T}' }),
    ];
    for (const aclExtensionJson of errorCases) {
        certificateState.aclExtensionJson = aclExtensionJson;
        const socket = createSocket();
        socket.clientId = 'client-1';
        const session = new ClientSession(socket);

        const connack = authenticate(session, socket);
        assert.equal(connack.reasonCode, REASON_SUCCESS, aclExtensionJson);
        assert.deepEqual(JSON.parse(connack.properties.userProperties.acl), [
            { topic: 'hash-2/#', action: 'read' },
            { topic: 'hash-2/hash-3/#', action: 'read' },
            { topic: 'hash-2/hash-3/hash-4/#', action: 'all' },
        ]);
    }

    certificateState.aclExtensionJson = null;
    certificateState.aclExtensionError = new Error('MQTT ACL extension is not a UTF8String');
    const socket = createSocket();
    socket.clientId = 'client-1';
    const session = new ClientSession(socket);
    const connack = authenticate(session, socket);
    assert.equal(connack.reasonCode, REASON_SUCCESS);
    assert.deepEqual(JSON.parse(connack.properties.userProperties.acl), [
        { topic: 'hash-2/#', action: 'read' },
        { topic: 'hash-2/hash-3/#', action: 'read' },
        { topic: 'hash-2/hash-3/hash-4/#', action: 'all' },
    ]);
});

// ---------------------------------------------------------------------------
// SUBSCRIBE
// ---------------------------------------------------------------------------

test('SUBSCRIBE grants readable topics and rejects everything else', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'read' },
    ]);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 7,
        subscriptions: [
            { topic: `${base}/a/b`, qos: 1 },
            { topic: 'outside/topic', qos: 2 },
        ],
    });

    const suback = onlyPacket(socket);
    assert.equal(suback.cmd, 'suback');
    assert.equal(suback.messageId, 7);
    assert.deepEqual(suback.granted, [0, REASON_NOT_AUTHORIZED]);

    assert.deepEqual(session.internal.topics.getSubscriptions(`${base}/a/b`), ['client-1']);
    assert.deepEqual(session.internal.topics.getSubscriptions('outside/topic'), []);
});

test('SUBSCRIBE downgrades requested QoS 1/2 to granted QoS 0', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'read' },
    ]);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 70,
        subscriptions: [
            { topic: `${base}/qos1`, qos: 1 },
            { topic: `${base}/qos2`, qos: 2 },
        ],
    });

    assert.deepEqual(onlyPacket(socket).granted, [0, 0]);
});

test('SUBSCRIBE treats an "all" ACL entry as readable and defaults qos to 0', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 8,
        subscriptions: [{ topic: `${base}/a` }],
    });

    assert.deepEqual(onlyPacket(socket).granted, [0]);
});

test('SUBSCRIBE does not grant a topic that only has write permission', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'write' },
    ]);

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 9,
        subscriptions: [{ topic: `${base}/a`, qos: 1 }],
    });

    assert.deepEqual(onlyPacket(socket).granted, [REASON_NOT_AUTHORIZED]);
    assert.deepEqual(session.internal.topics.getSubscriptions(`${base}/a`), []);
});

// ---------------------------------------------------------------------------
// UNSUBSCRIBE
// ---------------------------------------------------------------------------

const REASON_NO_SUBSCRIPTION_EXISTED = 0x11;

test('UNSUBSCRIBE removes the subscription and replies with UNSUBACK success', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'read' },
    ]);
    const topicName = `${base}/a`;

    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 10,
        subscriptions: [{ topic: topicName, qos: 1 }],
    });
    socket.writes.length = 0;

    session.handlePacket(socket, {
        cmd: 'unsubscribe',
        messageId: 11,
        unsubscriptions: [topicName],
    });

    const unsuback = onlyPacket(socket);
    assert.equal(unsuback.cmd, 'unsuback');
    assert.equal(unsuback.messageId, 11);
    assert.deepEqual(unsuback.granted, [REASON_SUCCESS]);
    assert.deepEqual(session.internal.topics.getSubscriptions(topicName), []);
});

test('UNSUBSCRIBE reports "no subscription existed" for unknown topics', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'unsubscribe',
        messageId: 12,
        unsubscriptions: [`${base}/missing`],
    });

    const unsuback = onlyPacket(socket);
    assert.equal(unsuback.cmd, 'unsuback');
    assert.equal(unsuback.messageId, 12);
    assert.deepEqual(unsuback.granted, [REASON_NO_SUBSCRIPTION_EXISTED]);
});

test('UNSUBSCRIBE only removes the requesting client and handles multiple topics', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'all' },
    ]);
    const subscribed = `${base}/a`;
    const unknown = `${base}/unknown`;

    session.internal.topics.addSubscription(subscribed, socket.clientId);
    session.internal.topics.addSubscription(subscribed, 'other-client');

    session.handlePacket(socket, {
        cmd: 'unsubscribe',
        messageId: 13,
        unsubscriptions: [subscribed, unknown],
    });

    const unsuback = onlyPacket(socket);
    assert.deepEqual(unsuback.granted, [REASON_SUCCESS, REASON_NO_SUBSCRIPTION_EXISTED]);
    assert.deepEqual(session.internal.topics.getSubscriptions(subscribed), ['other-client']);
});

// ---------------------------------------------------------------------------
// PUBLISH / forwarding
// ---------------------------------------------------------------------------

function subscribeTarget(topicName, clientId = 'target-1') {
    const socket = createSocket();
    defaultBrokerState.collect.addClient(clientId, { socket });
    defaultBrokerState.topics.addSubscription(topicName, clientId);
    return socket;
}

test('an authorised QoS 0 PUBLISH is forwarded to subscribers without an ack', () => {
    const topicName = topic();
    const targetSocket = subscribeTarget(topicName);
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'write' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('hello'),
        qos: 0,
        retain: false,
        dup: false,
    });

    assert.equal(socket.writes.length, 0);

    const forwarded = parsePacket(targetSocket.writes[0]);
    assert.equal(forwarded.cmd, 'publish');
    assert.equal(forwarded.topic, topicName);
    assert.equal(forwarded.payload.toString(), 'hello');
    assert.equal(forwarded.qos, 0);
    assert.equal(forwarded.retain, false);
    assert.equal(forwarded.dup, false);
});

test('an authorised QoS 1 PUBLISH is forwarded and acknowledged with reason 0', () => {
    const topicName = topic();
    const targetSocket = subscribeTarget(topicName);
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('qos1'),
        qos: 1,
        messageId: 11,
    });

    assert.equal(targetSocket.writes.length, 1);
    assert.equal(parsePacket(targetSocket.writes[0]).qos, 0);
    assert.equal(parsePacket(targetSocket.writes[0]).retain, false);
    const puback = onlyPacket(socket);
    assert.equal(puback.cmd, 'puback');
    assert.equal(puback.messageId, 11);
    assert.equal(puback.reasonCode, REASON_SUCCESS);
});

test('an authorised QoS 2 PUBLISH is forwarded and acknowledged with PUBREC reason 0', () => {
    const topicName = topic();
    subscribeTarget(topicName);
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'write' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('qos2'),
        qos: 2,
        messageId: 12,
    });

    const pubrec = onlyPacket(socket);
    assert.equal(pubrec.cmd, 'pubrec');
    assert.equal(pubrec.messageId, 12);
    assert.equal(pubrec.reasonCode, REASON_SUCCESS);
});

test('a QoS 2 PUBREL completes with PUBCOMP', () => {
    const { session, socket } = authenticatedSession();

    session.handlePacket(socket, { cmd: 'pubrel', messageId: 13 });

    const pubcomp = onlyPacket(socket);
    assert.equal(pubcomp.cmd, 'pubcomp');
    assert.equal(pubcomp.messageId, 13);
    assert.equal(pubcomp.reasonCode, REASON_SUCCESS);
});

test('retain PUBLISH is rejected as unsupported and not forwarded', () => {
    const topicName = topic();
    const targetSocket = subscribeTarget(topicName);
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('retained'),
        qos: 1,
        retain: true,
        messageId: 71,
    });

    assert.equal(targetSocket.writes.length, 0);
    const puback = onlyPacket(socket);
    assert.equal(puback.cmd, 'puback');
    assert.equal(puback.reasonCode, REASON_NOT_AUTHORIZED);
});

test('QoS 0 retain PUBLISH is dropped because retain is unsupported', () => {
    const topicName = topic();
    const targetSocket = subscribeTarget(topicName);
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('retained'),
        qos: 0,
        retain: true,
    });

    assert.equal(targetSocket.writes.length, 0);
    assert.equal(socket.writes.length, 0);
});

test('a PUBLISH without write permission is rejected per QoS', () => {
    const base = topic();
    const topicName = `${base}/denied`;

    for (const [qos, cmd] of [[1, 'puback'], [2, 'pubrec']]) {
        const { session, socket } = authenticatedSession([
            { topic: `${base}/#`, action: 'read' },
        ]);

        session.handlePacket(socket, {
            cmd: 'publish',
            topic: topicName,
            payload: Buffer.from('nope'),
            qos,
            messageId: 20 + qos,
        });

        const packet = onlyPacket(socket);
        assert.equal(packet.cmd, cmd);
        assert.equal(packet.reasonCode, REASON_NOT_AUTHORIZED);
    }
});

test('a rejected QoS 0 PUBLISH is dropped silently', () => {
    const base = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${base}/#`, action: 'read' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${base}/denied`,
        payload: Buffer.from('nope'),
        qos: 0,
    });

    assert.equal(socket.writes.length, 0);
});

test('forwarding skips subscriptions whose client has disappeared', () => {
    const topicName = topic();
    defaultBrokerState.topics.addSubscription(topicName, 'ghost-client');
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);

    assert.doesNotThrow(() => {
        session.handlePacket(socket, {
            cmd: 'publish',
            topic: topicName,
            payload: Buffer.from('hello'),
            qos: 0,
        });
    });

    assert.equal(socket.writes.length, 0);
    assert.ok(logs.some((args) => String(args[0]).includes('无法找到客户端')));
});

test('forwarding refuses to deliver a message across Space boundaries to another Space', () => {
    const targetSocket = createSocket();
    const target = new ClientSession(targetSocket);
    const targetId = 'target-other-space';
    targetSocket.clientId = targetId;
    target.internal.collect.addClient(targetId, target);
    target.internal.access.set(targetId, {
        namespace: 'space-a',
        sub: ['space-a/#'],
        layerPub: [],
        certPub: [],
        pub: [],
    });
    const crossTopic = 'space-b/private/x';
    target.internal.topics.addSubscription(crossTopic, targetId);

    const { session, socket } = authenticatedSession([
        { topic: 'space-b/#', action: 'all' },
    ]);
    session.handlePacket(socket, {
        cmd: 'publish',
        topic: crossTopic,
        payload: Buffer.from('cross-space'),
        qos: 0,
    });

    assert.equal(targetSocket.writes.length, 0);
    assert.ok(logs.some((args) => String(args[0]).includes('拒绝跨 Space 投递')));
});

test('forwarding delivers the message to every subscriber', () => {
    const topicName = topic();
    const first = subscribeTarget(topicName, 'target-1');
    const second = subscribeTarget(topicName, 'target-2');
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);

    session.handlePacket(socket, {
        cmd: 'publish',
        topic: topicName,
        payload: Buffer.from('broadcast'),
        qos: 0,
    });

    assert.equal(first.writes.length, 1);
    assert.equal(second.writes.length, 1);
    assert.equal(parsePacket(first.writes[0]).payload.toString(), 'broadcast');
    assert.equal(parsePacket(second.writes[0]).payload.toString(), 'broadcast');
});

// ---------------------------------------------------------------------------
// Other packet types
// ---------------------------------------------------------------------------

test('PINGREQ is answered with PINGRESP', () => {
    const session = new ClientSession(createSocket());

    session.handlePacket(session.socket, { cmd: 'pingreq' });

    assert.equal(onlyPacket(session.socket).cmd, 'pingresp');
});

test('DISCONNECT ends the socket', () => {
    const session = new ClientSession(createSocket());

    session.handlePacket(session.socket, { cmd: 'disconnect' });

    assert.equal(session.socket.ended, true);
    assert.equal(session.socket.writes.length, 0);
});

test('an unsupported packet type is logged and ignored', () => {
    const session = new ClientSession(createSocket());

    session.handlePacket(session.socket, { cmd: 'pubcomp' });

    assert.equal(session.socket.writes.length, 0);
    assert.ok(logs.some((args) => String(args[0]).includes('未处理的包类型')));
});

// ---------------------------------------------------------------------------
// Cleanup
// ---------------------------------------------------------------------------

test('delete removes the client, challenge, ACL and topic subscriptions', () => {
    const topicName = topic();
    const { session, socket } = authenticatedSession([
        { topic: `${topicName.split('/')[0]}/#`, action: 'all' },
    ]);
    const collector = session.internal.collect;
    collector.addClient(socket.clientId, session);
    collector.addChallenge(socket.clientId, 'challenge-1');
    session.internal.topics.addSubscription(topicName, socket.clientId);

    session.delete(socket.clientId);

    assert.equal(collector.hasClient(socket.clientId), false);
    assert.equal(collector.getChallenge(socket.clientId), undefined);
    assert.equal(session.internal.acl.getAcl(socket.clientId), undefined);
    assert.deepEqual(session.internal.topics.getSubscriptions(topicName), []);
});

test('delete before AUTH cleans up without throwing', () => {
    const session = new ClientSession(createSocket());
    session.internal.collect.addClient('never-authenticated', session);
    session.internal.collect.addChallenge('never-authenticated', 'challenge-1');

    assert.doesNotThrow(() => session.delete('never-authenticated'));

    assert.equal(session.internal.collect.getClient('never-authenticated'), undefined);
    assert.equal(session.internal.collect.getChallenge('never-authenticated'), undefined);
    assert.equal(session.internal.acl.getAcl('never-authenticated'), undefined);
});

test('parse feeds a generated CONNECT packet into handleConnect', () => {
    const session = new ClientSession(createSocket());
    const packet = mqttPacket.generate(
        {
            cmd: 'connect',
            protocolId: 'MQTT',
            protocolVersion: 5,
            clean: true,
            clientId: 'parsed-client',
        },
        { protocolVersion: 5 }
    );

    session.parse(packet);

    assert.match(session.socket.clientId, /^parsed-client_broker_/);
    assert.equal(onlyPacket(session.socket).cmd, 'auth');
});

test('the session parser speaks MQTT 5 and accepts AUTH packets', () => {
    const session = new ClientSession(createSocket());
    const errorsBefore = errorLogs.length;
    const authPacket = mqttPacket.generate(
        {
            cmd: 'auth',
            reasonCode: REASON_CONTINUE_AUTH,
            properties: {
                authenticationMethod: 'certchain',
                authenticationData: 'not-json',
            },
        },
        { protocolVersion: 5 }
    );

    // AUTH packets are only parsable with protocolVersion 5.
    assert.doesNotThrow(() => session.parse(authPacket));
    assert.equal(errorLogs.length, errorsBefore);
});
