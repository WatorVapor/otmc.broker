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
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Encode(buf) {
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) zeros++;

  let value = 0n;
  for (const byte of buf) value = (value << 8n) | BigInt(byte);

  let out = '';
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  return BASE58_ALPHABET[0].repeat(zeros) + out;
}

// 与 Nodejs_Broker/redis_config.mjs 的 nodeId 计算保持一致：
// internal-server 证书 SPKI PEM 的 SHA-256 Base58。
function nodeIdFromCertificate(cert) {
  if (!cert || !cert.raw) throw new Error('peer certificate missing raw DER');
  const x509 = new crypto.X509Certificate(cert.raw);
  const spkiPem = x509.publicKey.export({ type: 'spki', format: 'pem' });
  return base58Encode(crypto.createHash('sha256').update(spkiPem).digest());
}

function buildTlsOptions(server, expectedNodeId) {
  const verifyMode = typeof server.verify === 'string'
    ? server.verify.toLowerCase()
    : '';
  // 默认按严格模式校验证书链；只有显式 `verify none` 才关闭。
  const rejectUnauthorized = verifyMode !== 'none';

  const opts = {
    host: server.host,                // IPv6 字符串直接给，不要拼 URL
    port: server.port,
    rejectUnauthorized,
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

  // HAProxy 的 sni 参数映射为 TLS servername。
  const sni = server.sni ?? server.options?.sni;
  if (!opts.servername && typeof sni === 'string' && sni) {
    opts.servername = sni;
  }

  if (verifyMode === 'none') {
    opts.rejectUnauthorized = false;                // 仅显式配置时关闭（不推荐）
    delete opts.checkServerIdentity;
  } else {
    opts.rejectUnauthorized = true;                 // CA 链校验始终生效
    // 后端地址是动态 Tailscale IPv6，而 internal-server 证书 SAN 固定为
    // localhost / *.wator.xyz / 127.0.0.1，不能按连接地址校验主机名。
    // 改用后端 nodeId（证书 SPKI PEM 的 SHA-256 Base58）校验对端身份。
    opts.checkServerIdentity = (host, cert) => {
      if (!expectedNodeId) return tls.checkServerIdentity(host, cert);
      try {
        const actualNodeId = nodeIdFromCertificate(cert);
        if (actualNodeId !== expectedNodeId) {
          return new Error(
            `certificate nodeId mismatch: expected ${expectedNodeId}, got ${actualNodeId}`
          );
        }
        return undefined;
      } catch (err) {
        return new Error(`unable to verify backend certificate identity: ${err.message}`);
      }
    };
  }

  return opts;
}

function openBackendSocket(server, expectedNodeId) {
  if (server.ssl) return tls.connect(buildTlsOptions(server, expectedNodeId));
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

  const expectedNodeId = backend.nodeId
    ?? (typeof backend.name === 'string'
      ? backend.name.replace(/^mqtt_backend_/, '')
      : undefined);

  let socket;
  try {
    socket = openBackendSocket(server, expectedNodeId);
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
    console.log(`[MqttProxy] backend -> ws (${backendId}):`, chunk.length, 'bytes');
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

  try { 
    return socket.write(message);
  }
  catch (e) { 
    console.error('[MqttProxy] relay write error:', e?.message); return false; 
  }
}

// ============================================================
// 6. 清理所有连接
// ============================================================
function destoryWorld() {
  console.log('[MqttProxy] destoryWorld: clearing all connections...');
  for (const id of [...connections.keys()]) releaseConnection(id);
}

export { buildTlsOptions, nodeIdFromCertificate, createNewConnection, releaseConnection, relayMessageToBackend, destoryWorld };
