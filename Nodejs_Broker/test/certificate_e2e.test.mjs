// End-to-end check with the real `openssl` binary and real X.509 / crypto:
// a throwaway root -> parent -> Top -> Intermediate -> Leaf chain is issued in
// a temp directory, then driven through ClientSession CONNECT/AUTH and ACL
// enforcement. Skipped automatically when openssl is unavailable.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, mock, test } from 'node:test';

mock.method(console, 'log', () => {});
mock.method(console, 'error', () => {});

// Only the environment-specific certificate paths are mocked; hashing,
// X509Certificate validation and signature verification are all real.
const configState = {
    config: { mqtt: { client: { caRoot: Buffer.alloc(0), caTrusted: Buffer.alloc(0) } } },
};
mock.module('../config.mjs', {
    exports: { config: configState.config },
});

const mqttPacket = (await import('mqtt-packet')).default;
const bs58 = (await import('bs58')).default;
const { ClientSession } = await import('../client_session.mjs');
const { defaultBrokerState } = await import('../broker_state.mjs');

after(() => {
    mock.restoreAll();
    if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
});

let opensslAvailable = true;
try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
} catch {
    opensslAvailable = false;
}
const skip = opensslAvailable ? false : 'openssl binary is not available';

let tempDir;
let root;
let parent;
let customChain;
let invalidChain;
let defaultChain;
let serial = 1;

function openssl(args) {
    return execFileSync('openssl', args, { encoding: 'utf8' });
}

function derLength(len) {
    if (len < 0x80) return Buffer.from([len]);
    const bytes = [];
    let n = len;
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function aclExtensionDerHex(jsonText) {
    const body = Buffer.from(jsonText, 'utf8');
    return Buffer.concat([
        Buffer.from([0x0c]), // UTF8String
        derLength(body.length),
        body,
    ]).toString('hex');
}

function makeKey(name) {
    const keyPath = path.join(tempDir, `${name}.key`);
    openssl([
        'genpkey', '-algorithm', 'EC',
        '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-out', keyPath,
    ]);
    return keyPath;
}

function makeSelfSignedCa(name) {
    const keyPath = makeKey(name);
    const certPath = path.join(tempDir, `${name}.crt`);
    openssl([
        'req', '-x509', '-new', '-key', keyPath,
        '-subj', `/CN=${name}`,
        '-days', '2', '-sha256',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-addext', 'subjectKeyIdentifier=hash',
        '-out', certPath,
    ]);
    return readCert(name, certPath, keyPath);
}

function issueCert(name, issuer, { isCA, aclJson } = {}) {
    const keyPath = makeKey(name);
    const certPath = path.join(tempDir, `${name}.crt`);
    const csrPath = path.join(tempDir, `${name}.csr`);
    openssl([
        'req', '-new', '-key', keyPath,
        '-subj', `/CN=${name}`,
        '-out', csrPath,
    ]);

    const extPath = path.join(tempDir, `${name}.ext`);
    const extLines = [
        '[ v3_req ]',
        `basicConstraints=critical,${isCA ? 'CA:TRUE' : 'CA:FALSE'}`,
        isCA
            ? 'keyUsage=critical,keyCertSign,cRLSign'
            : 'keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth',
        'subjectKeyIdentifier=hash',
        'authorityKeyIdentifier=keyid,issuer',
    ];
    if (aclJson !== undefined) {
        extLines.push(`1.3.6.1.4.1.99999.1.1=DER:${aclExtensionDerHex(aclJson)}`);
    }
    fs.writeFileSync(extPath, `${extLines.join('\n')}\n`, 'utf8');

    openssl([
        'x509', '-req', '-in', csrPath,
        '-CA', issuer.certPath, '-CAkey', issuer.keyPath,
        '-set_serial', String(serial++),
        '-days', '2', '-sha256',
        '-extfile', extPath, '-extensions', 'v3_req',
        '-out', certPath,
    ]);
    return readCert(name, certPath, keyPath);
}

function readCert(name, certPath, keyPath) {
    return {
        name,
        certPath,
        keyPath,
        pem: fs.readFileSync(certPath, 'utf8'),
        keyPem: fs.readFileSync(keyPath, 'utf8'),
    };
}

function spkiHashOf(cert) {
    const x509 = new crypto.X509Certificate(cert.pem);
    const der = x509.publicKey.export({ type: 'spki', format: 'der' });
    return bs58.encode(crypto.createHash('sha256').update(der).digest());
}

function buildSpaceChain(prefix, topAclJson) {
    const top = issueCert(`${prefix}-top`, parent, { isCA: true, aclJson: topAclJson });
    const intermediate = issueCert(`${prefix}-intermediate`, top, { isCA: true });
    const leaf = issueCert(`${prefix}-leaf`, intermediate, { isCA: false });
    const T = spkiHashOf(top);
    const I = spkiHashOf(intermediate);
    const L = spkiHashOf(leaf);
    return {
        top,
        intermediate,
        leaf,
        T,
        I,
        L,
        keyAddress: L,
    };
}

function configure(chain) {
    configState.config.mqtt.client.caRoot = Buffer.from(root.pem);
    configState.config.mqtt.client.caTrusted = Buffer.from(
        [parent.pem, chain.top.pem, chain.intermediate.pem].join('\n')
    );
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

function lastPacket(socket) {
    assert.ok(socket.writes.length > 0, 'expected a written packet');
    return parsePacket(socket.writes[socket.writes.length - 1]);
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

function connect(clientId) {
    const socket = createSocket();
    const session = new ClientSession(socket);
    session.handlePacket(socket, {
        cmd: 'connect',
        protocolId: 'MQTT',
        protocolVersion: 5,
        clean: true,
        clientId,
    });
    const auth = lastPacket(socket);
    assert.equal(auth.cmd, 'auth');
    assert.equal(auth.reasonCode, 0x18);
    const challenge = auth.properties.authenticationData.toString();
    socket.writes.length = 0;
    return { session, socket, challenge };
}

function signedChallenge(chain, challenge, offsetMs = 0) {
    const data = {
        challenge,
        timeStamp: new Date(Date.now() + offsetMs).toISOString(),
    };
    const signature = crypto
        .createSign('SHA256')
        .update(JSON.stringify(data))
        .end()
        .sign(chain.leaf.keyPem, 'base64');
    return { data, signature, algorithm: 'SHA256', keyAddress: chain.keyAddress };
}

function sendAuth(session, socket, chain, challenges) {
    session.handlePacket(socket, {
        cmd: 'auth',
        properties: {
            authenticationMethod: 'certchain',
            authenticationData: JSON.stringify({
                cert: chain.leaf.pem,
                challenges,
            }),
        },
    });
    return lastPacket(socket);
}

before(() => {
    if (!opensslAvailable) return;
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nodejs-broker-e2e-'));
    root = makeSelfSignedCa('root');
    parent = issueCert('parent', root, { isCA: true });
    customChain = buildSpaceChain(
        'custom',
        JSON.stringify({
            version: 1,
            type: 'ceiling',
            namespace: '{T}',
            pub: ['{T}/{I}/{L}/allowed/#'],
            sub: ['{T}/{I}/#'],
        })
    );
    invalidChain = buildSpaceChain(
        'invalid',
        JSON.stringify({
            version: 1,
            type: 'ceiling',
            namespace: '{T}',
            sub: ['other-space/#'],
        })
    );
    defaultChain = buildSpaceChain('default', undefined);
});

beforeEach(() => {
    defaultBrokerState.clear();
});

test('real temporary cert chain: CONNECT/AUTH succeeds and enforces embedded ACL', { skip }, () => {
    configure(customChain);
    const { session, socket, challenge } = connect('e2e-custom');
    const connack = sendAuth(session, socket, customChain, [
        signedChallenge(customChain, challenge),
    ]);

    assert.equal(connack.cmd, 'connack');
    assert.equal(connack.reasonCode, 0x00);
    assert.equal(socket.ended, false);

    const { T, I, L } = customChain;
    const acl = JSON.parse(connack.properties.userProperties.acl);
    assert.ok(acl.some((entry) => entry.topic === `${T}/${I}/#` && entry.action === 'read'));
    assert.ok(acl.some((entry) => entry.topic === `${T}/${I}/${L}/allowed/#` && entry.action === 'write'));

    socket.writes.length = 0;
    session.handlePacket(socket, {
        cmd: 'subscribe',
        messageId: 1,
        subscriptions: [
            { topic: `${T}/${I}/allowed`, qos: 1 },
            { topic: `${T}/other`, qos: 1 },
        ],
    });
    assert.deepEqual(lastPacket(socket).granted, [0, 0x87]);

    socket.writes.length = 0;
    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/allowed/x`,
        payload: Buffer.from('ok'),
        qos: 1,
        messageId: 2,
    });
    assert.equal(lastPacket(socket).reasonCode, 0x00);

    socket.writes.length = 0;
    session.handlePacket(socket, {
        cmd: 'publish',
        topic: `${T}/${I}/${L}/denied/x`,
        payload: Buffer.from('no'),
        qos: 1,
        messageId: 3,
    });
    assert.equal(lastPacket(socket).reasonCode, 0x87);
});

test('real chain: challenge nonce is consumed and replay is rejected', { skip }, () => {
    configure(customChain);
    const { session, socket, challenge } = connect('e2e-replay');
    const challenges = [signedChallenge(customChain, challenge)];
    const first = sendAuth(session, socket, customChain, challenges);
    assert.equal(first.reasonCode, 0x00);
    assert.equal(session.internal.collect.getChallenge(socket.clientId), undefined);

    socket.writes.length = 0;
    const replay = sendAuth(session, socket, customChain, challenges);
    // After initial auth, a replayed cert-auth packet is handled as a post-auth
    // refresh attempt and fails with DISCONNECT (not CONNACK).
    assert.equal(replay.cmd, 'disconnect');
    assert.equal(replay.reasonCode, 0x87);
    assert.equal(socket.ended, true);
});

test('real chain: 5-minute challenge time window is enforced', { skip }, () => {
    configure(customChain);

    const within = connect('e2e-within-window');
    assert.equal(
        sendAuth(within.session, within.socket, customChain, [
            signedChallenge(customChain, within.challenge, -4 * 60 * 1000),
        ]).reasonCode,
        0x00
    );

    const tooOld = connect('e2e-too-old');
    assert.equal(
        sendAuth(tooOld.session, tooOld.socket, customChain, [
            signedChallenge(customChain, tooOld.challenge, -6 * 60 * 1000),
        ]).reasonCode,
        0x87
    );
});

test('real chain: missing or invalid ACL extension falls back to default ceiling ACL', { skip }, () => {
    for (const [label, chain] of [
        ['invalid', invalidChain],
        ['absent', defaultChain],
    ]) {
        configure(chain);
        const { session, socket, challenge } = connect(`e2e-${label}`);
        const connack = sendAuth(session, socket, chain, [
            signedChallenge(chain, challenge),
        ]);
        assert.equal(connack.reasonCode, 0x00, label);

        const { T, I, L } = chain;
        assert.deepEqual(JSON.parse(connack.properties.userProperties.acl), [
            { topic: `${T}/#`, action: 'read' },
            { topic: `${T}/${I}/#`, action: 'read' },
            { topic: `${T}/${I}/${L}/#`, action: 'all' },
        ], label);

        socket.writes.length = 0;
        session.handlePacket(socket, {
            cmd: 'subscribe',
            messageId: 10,
            subscriptions: [
                { topic: `${T}/#`, qos: 1 },
                { topic: 'other-space/#', qos: 1 },
            ],
        });
        assert.deepEqual(lastPacket(socket).granted, [0, 0x87], label);
    }
});
