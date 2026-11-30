// multi-bridge-server.js
import mqtt from 'mqtt';
import { matchBackendById } from './MqttBackEnd.mjs';
import crypto from 'crypto';

import { parser, generate } from 'mqtt-packet';

/**
 * 创建基于 mqtt-packet 的边界解析器
 * @param {(packet: object, raw: Buffer) => void} onPacket 每收满一个完整报文时回调
 * @param {object} [opts]
 * @param {number} [opts.protocolVersion=4] 4=MQTT 3.1.1, 5=MQTT 5.0
 * @returns {{ feed: (chunk: Buffer) => void, reset: () => void, parser: object }}
 */
export function createPacketBoundaryParser(onPacket, { protocolVersion = 4 } = {}) {
  const p = parser({ protocolVersion });

  p.on('packet', (packet) => {
    // packet 是结构化的完整 MQTT 报文对象
    // raw 是它重新编码后的 Buffer（如需原始字节可自行维护映射）
    const raw = generate(packet);
    onPacket(packet, raw);
  });

  p.on('error', (err) => {
    // 剩余长度非法 / 未知报文类型 / 报文过大等
    throw err;
  });

  return {
    feed(chunk) { p.parse(chunk); },
    reset() { /* mqtt-packet 不暴露 reset，需重建 parser */ },
    parser: p,
  };
}

// ============================================================
// 6. MQTT 连接池
// ============================================================
// ============================================================
// 连接表：connectionId -> { backendId, entry, subs: Set }
//   entry  : 连接池中的条目（getBackendClient 返回的那个）
//   subs   : 本连接持有的 topic 订阅引用（release 时逐个减引用）
// ============================================================
const connections = new Map();

// ============================================================
// 创建连接：从池里取（或新建）一个后端 MQTT client，
// 登记一条 connectionId，返回给调用方（WS 层）
// ============================================================
function createNewConnection(backendId) {
    const entry = getBackendClient(backendId);
    if (!entry) {
        console.warn('[MqttProxy] createNewConnection backend not found:', backendId);
        return null;
    }

    const connectionId = `${backendId}-${crypto.randomBytes(16).toString('hex')}`;
    connections.set(connectionId, {
        backendId,
        entry,
        subs: new Set(),
    });

    console.log(
        '[MqttProxy] createNewConnection',
        { backendId, connectionId, refCount: entry.refCount }
    );
    return connectionId;
}

// ============================================================
// 释放连接：先把本连接持有的 topic 引用全部释放，
// 再从后端连接池减引用（池内 refCount 归零后由空闲定时器回收）
// ============================================================
function releaseConnection(connectionId) {
    const conn = connections.get(connectionId);
    if (!conn) {
        console.warn('[MqttProxy] releaseConnection unknown:', connectionId);
        return;
    }

    for (const sub of conn.subs) {
        releaseTopic(conn.entry, conn.backendId, sub);
    }
    conn.subs.clear();

    releaseBackend(conn.backendId);
    connections.delete(connectionId);

    console.log(
        '[MqttProxy] releaseConnection',
        { connectionId, refCountLeft: conn.entry.refCount }
    );
}

// ============================================================
// 转发：把一条消息 publish 到后端 MQTT（纯转发，不做其他任何事）
//   - 只校验 connection 归属和 message 结构
//   - 成功后立即返回 true，不等 publish 回调（fire-and-forget）
//   - publish 失败只打日志，不回传（失败由上层 MQTT 的 QoS/回调兜底）
// ============================================================
function relayMessageToBackend(backendId, connectionId, message) {
    const conn = connections.get(connectionId);
    if (!conn) {
        console.warn('[MqttProxy] relay: unknown connectionId', connectionId);
        return false;
    }
    if (conn.backendId !== backendId) {
        console.warn('[MqttProxy] relay: backend mismatch', { backendId, actual: conn.backendId });
        return false;
    }
    if (!message || typeof message.topic !== 'string' || message.topic.length === 0) {
        console.warn('[MqttProxy] relay: invalid message');
        return false;
    }
    if (!conn.entry.client.connected) {
        console.warn('[MqttProxy] relay: client not connected', backendId);
        return false;
    }

    const payload = message.payload ?? '';
    const options = message.options ?? { qos: 0 };

    try {
        conn.entry.client.publish(message.topic, payload, options, (err) => {
            if (err) {
                console.error(
                    `[MqttProxy] publish "${message.topic}" error:`,
                    err.message
                );
            }
        });
        return true;
    } catch (e) {
        console.error('[MqttProxy] publish throw:', e?.message);
        return false;
    }
}

function getBackendClient(backendId) {
    console.log('[MqttProxy] creating connection to backend:=<',backendId,'>');
    const existing = pools.get(backendId);
    if (existing) {
        existing.refCount++;
        if (existing.closeTimer) {
            clearTimeout(existing.closeTimer);
            existing.closeTimer = null;
        }
        return existing;
    }

    const backEnd = matchBackendById(backendId);
    if (!backEnd) return null;

    const client = mqtt.connect(backEnd.url, backEnd.options);

    const entry = {
        client,
        refCount: 1,
        closeTimer: null,
        subscribers: new Set(),
    };
    pools.set(backendId, entry);

    client.on('connect', () => {
        console.log(`[MQTT] ${backendId} connected`);
        for (const sub of entry.subscribers) {
            client.subscribe(sub.topic, (err) => {
                if (err) {
                    console.error(
                        `[MQTT] ${backendId} re-subscribe "${sub.topic}" error:`,
                        err.message
                    );
                }
            });
        }
    });
    client.on('reconnect', () => console.log(`[MQTT] ${backendId} reconnecting...`));
    client.on('error', (err) => console.error(`[MQTT] ${backendId} error:`, err.message));
    client.on('close', () => console.log(`[MQTT] ${backendId} closed`));

    client.on('message', (msgTopic, payload) => {
        const text = payload.toString();
        for (const sub of entry.subscribers) {
            if (sub.ws.readyState !== WebSocket.OPEN) continue;
            if (!mqttMatch(sub.topic, msgTopic)) continue;
            sub.ws.send(JSON.stringify({
                backend: backendId,
                topic: msgTopic,
                payload: text,
            }));
        }
    });

    return entry;
}

function releaseBackend(backendId) {
    const entry = pools.get(backendId);
    if (!entry) return;
    entry.refCount = Math.max(0, entry.refCount - 1);
    if (entry.refCount > 0 || entry.closeTimer) return;

    entry.closeTimer = setTimeout(() => {
        const e = pools.get(backendId);
        if (e !== entry || e.refCount > 0) return;
        e.client.end(true);
        pools.delete(backendId);
        console.log(`[MQTT] ${backendId} pool removed (idle)`);
    }, IDLE_TIMEOUT_MS);
}

// ============================================================
// 7. topic 引用计数
// ============================================================
function acquireTopic(entry, backendId, ws, topic) {
    const key = `${backendId}\u0000${topic}`;
    const n = topicRefs.get(key) ?? 0;
    topicRefs.set(key, n + 1);

    const sub = { ws, topic };
    entry.subscribers.add(sub);

    if (n === 0) {
        entry.client.subscribe(topic, (err) => {
            if (err) console.error(
                `[MQTT] ${backendId} subscribe "${topic}" error:`,
                err.message
            );
        });
    }
    return sub;
}

function releaseTopic(entry, backendId, sub) {
    if (shuttingDown) return;
    entry.subscribers.delete(sub);

    const key = `${backendId}\u0000${sub.topic}`;
    const n = (topicRefs.get(key) ?? 1) - 1;
    if (n <= 0) {
        topicRefs.delete(key);
        try {
            entry.client.unsubscribe(sub.topic, () => {});
        } catch { /* client 可能已 end */ }
    } else {
        topicRefs.set(key, n);
    }
}

// ============================================================
// 8. MQTT 通配符匹配
// ============================================================
function mqttMatch(filter, topic) {
    if (filter === topic) return true;
    const f = filter.split('/');
    const t = topic.split('/');
    for (let i = 0; i < f.length; i++) {
        if (f[i] === '#') return true;
        if (t[i] === undefined) return false;
        if (f[i] === '+') continue;
        if (f[i] !== t[i]) return false;
    }
    return f.length === t.length;
}

export { createNewConnection,  releaseConnection, relayMessageToBackend };