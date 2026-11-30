// multi-bridge-server.js
import { matchBackendById } from './MqttBackEnd.mjs';
import crypto from 'crypto';
import net from 'net';
import tls from 'tls';
import fs from 'fs';

// ============================================================
// 0. 可选：MQTT 报文边界解析器
//    纯 TCP 透传模式下用不到；如果你确认其它地方也不再使用，
//    下面这一段连同 `mqtt-packet` 依赖都可以删掉
// ============================================================
import { parser, generate } from 'mqtt-packet';

export function createPacketBoundaryParser(onPacket, { protocolVersion = 4 } = {}) {
  const p = parser({ protocolVersion });
  p.on('packet', (packet) => {
    const raw = generate(packet);
    onPacket(packet, raw);
  });
  p.on('error', (err) => { throw err; });
  return {
    feed(chunk) { p.parse(chunk); },
    reset() { /* mqtt-packet 不支持 reset，需要重建 */ },
    parser: p,
  };
}

// ============================================================
// 1. 连接表
//   connectionId -> { backendId, entry:{ socket, server }, wss, subs }
// ============================================================
const connections = new Map();

// ============================================================
// 2. 后端 TCP/TLS 连接参数
// ============================================================
function buildTlsOptions(server) {
  const opts = {
    host: server.host,                // IPv6 字符串直接给，不要拼 URL
    port: server.port,
    rejectUnauthorized: server.verify === 'required',
    // 注意：如果 host 是 IP 而证书 CN/SAN 是域名，
    // 需在 server.options 里显式指定 servername，例如：
    //   options: { servername: 'broker.internal' }
  };

  if (server.caFile) opts.ca = fs.readFileSync(server.caFile);

  if (server.crt) {
    const pem = fs.readFileSync(server.crt);
    opts.cert = pem;
    // 文件名 .crt.key.pem 表示证书和私钥合并在一个 pem 里
    if (pem.includes('PRIVATE KEY')) opts.key = pem;
  }
  if (server.keyFile) opts.key = fs.readFileSync(server.keyFile);

  if (server.options && typeof server.options === 'object') {
    Object.assign(opts, server.options);
  }

  // ★ 方案 B：链校验保留，仅跳过主机名（IP/SAN）校验
  //   适用场景：Tailscale / 私有网段，网络层身份已确认，
  //   但 broker 证书 SAN 是 127.0.0.1 或别的名字，与连接地址不一致。
  if (server.verify === 'required') {
    opts.rejectUnauthorized = true;                 // 链校验继续生效
    opts.checkServerIdentity = () => undefined;     // 只跳过主机名比对
  } else if (server.verify === 'none') {
    opts.rejectUnauthorized = false;                // 全部关闭（不推荐）
  }

  return opts;
}

function openBackendSocket(server) {
  if (server.ssl) return tls.connect(buildTlsOptions(server));
  return net.connect({ host: server.host, port: server.port });
}

// ============================================================
// 3. 创建连接：TCP/TLS 建链 + 双向透传
// ============================================================
function createNewConnection(backendId, ws) {
  const backend = matchBackendById(backendId);
  if (!backend) {
    console.warn('[MqttProxy] createNewConnection backend not found:', backendId);
    return null;
  }

  const server = Array.isArray(backend.servers) ? backend.servers[0] : null;
  if (!server) {
    console.warn('[MqttProxy] createNewConnection no server for backend:', backendId);
    return null;
  }

  console.log(
    '[MqttProxy] createNewConnection target:',
    `${server.ssl ? 'tls' : 'tcp'}://${server.host}:${server.port}`
  );

  let socket;
  try {
    socket = openBackendSocket(server);
  } catch (e) {
    console.error('[MqttProxy] openBackendSocket failed:', e.message);
    return null;
  }
  socket.setNoDelay(true);

  const connectionId = `${backendId}-${crypto.randomBytes(32).toString('hex')}`;
  const conn = {
    backendId,
    entry: { socket, server },
    wss: ws,
    subs: new Set(),
  };
  connections.set(connectionId, conn);

  // ---------- 后端 -> WebSocket ----------
  socket.on('connect', () => {
    console.log(`[MqttProxy] backend tcp connected: ${server.host}:${server.port} (${backendId})`);
  });
  socket.on('secureConnect', () => {
    console.log(`[MqttProxy] backend tls handshake ok (${backendId})`);
  });
  socket.on('data', (chunk) => {
    if (ws && ws.readyState === 1 /* OPEN */) {
      try { ws.send(chunk, { binary: true }); }
      catch (e) { console.error('[MqttProxy] ws.send error:', e.message); }
    }
  });
  socket.on('error', (e) => {
    console.error(`[MqttProxy] backend socket error (${backendId}):`, e.message);
  });
  socket.on('close', (hadError) => {
    console.warn(`[MqttProxy] backend socket closed (${backendId}), hadError=${hadError}`);
    if (connections.get(connectionId) === conn) releaseConnection(connectionId);
  });

  // ---------- WebSocket -> 后端（简单透传） ----------
  if (ws && typeof ws.on === 'function' && !ws.__mqttProxyBound) {
    ws.__mqttProxyBound = true;

    ws.on('message', (data) => {
      const buf = Buffer.isBuffer(data)
        ? data
        : data instanceof ArrayBuffer
          ? Buffer.from(data)
          : Buffer.from(data);
      if (!socket.destroyed) socket.write(buf);
    });

    ws.on('close', () => releaseConnection(connectionId));
    ws.on('error', (e) => console.error('[MqttProxy] ws error:', e.message));
  }

  return connectionId;
}

// ============================================================
// 4. 释放连接
// ============================================================
function releaseConnection(connectionId) {
  const conn = connections.get(connectionId);
  if (!conn) return;
  connections.delete(connectionId);

  const socket = conn.entry?.socket;
  if (socket && !socket.destroyed) {
    try { socket.end(); } catch { /* ignore */ }
    try { socket.destroy(); } catch { /* ignore */ }
  }
  conn.subs?.clear();

  console.log('[MqttProxy] releaseConnection', { connectionId });
}

// ============================================================
// 5. 手动转发（可选）
//    如果不用自动透传（第 3 步里的 ws.on('message')），
//    外部可以调用这个函数把字节写给后端
// ============================================================
function relayMessageToBackend(backendId, connectionId, message) {
  console.log('[MqttProxy] relayMessageToBackend message:=<', message, '>');
  const conn = connections.get(connectionId);
  if (!conn) { console.warn('[MqttProxy] relay: unknown connectionId', connectionId); return false; }
  if (conn.backendId !== backendId) { console.warn('[MqttProxy] relay: backend mismatch'); return false; }

  const socket = conn.entry?.socket;
  if (!socket || socket.destroyed) { console.warn('[MqttProxy] relay: socket not ready'); return false; }

  const payload = message?.payload ?? message;
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload ?? '');
  try { return socket.write(buf); }
  catch (e) { console.error('[MqttProxy] relay write error:', e?.message); return false; }
}

// ============================================================
// 6. 清理所有连接
// ============================================================
function destoryWorld() {
  console.log('[MqttProxy] destoryWorld: clearing all connections...');
  for (const id of [...connections.keys()]) releaseConnection(id);
}

export { createNewConnection, releaseConnection, relayMessageToBackend, destoryWorld };
