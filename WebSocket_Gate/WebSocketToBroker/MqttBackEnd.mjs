// multi-bridge-server.js
// ============================================================
// 1. 多个 MQTT 后端配置
// ============================================================
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BACKEND_CONFIG = {
    path: "/usr/local/etc/haproxy/backends"
};

// ------------------------------------------------------------
// HAProxy .cfg 解析器
// ------------------------------------------------------------
// 带参数的 flag：flag value
const ARG_FLAGS = new Set([
    'ca-file', 'crt', 'key', 'verify', 'weight', 'maxconn', 'minconn',
    'sni', 'proto', 'inter', 'rise', 'fall', 'fastinter', 'downinter',
]);

// 无参数的 flag：仅出现即为 true
const NOARG_FLAGS = new Set([
    'ssl', 'check', 'backup', 'disabled', 'send-proxy', 'send-proxy-v2',
    'no-sslv3', 'no-tlsv10', 'no-tlsv11', 'force-tlsv12', 'force-tlsv13',
]);

// 解析地址，支持 [IPv6]:port 与 host:port 两种形式
const parseAddr = (s) => {
    if (s.startsWith('[')) {                       // 例：[fd7a:115c:a1e0::10]:18883
        const end = s.indexOf(']');
        const host = s.slice(1, end);
        const rest = s.slice(end + 1);
        return { host, port: rest.startsWith(':') ? Number(rest.slice(1)) : null };
    }
    const i = s.lastIndexOf(':');                  // host:port 或无端口
    if (i === -1) return { host: s, port: null };
    return { host: s.slice(0, i), port: Number(s.slice(i + 1)) };
};

// 解析一行 server 指令
const parseServer = (toks) => {
    const [name, addr, ...rest] = toks;
    const { host, port } = parseAddr(addr);

    const options = {};
    for (let i = 0; i < rest.length; ) {
        const t = rest[i];
        if (ARG_FLAGS.has(t))       { options[t] = rest[i + 1]; i += 2; }
        else if (NOARG_FLAGS.has(t)){ options[t] = true;       i += 1; }
        else                        { (options._unknown ??= []).push(t); i += 1; }
    }

    return {
        name,
        host,
        port,
        ssl:    options.ssl === true,
        caFile: options['ca-file'] ?? null,
        crt:    options.crt ?? null,
        verify: options.verify ?? null,
        options,
    };
};

// 解析整个 .cfg 文件：去注释、合并续行、提取 backend/mode/server
const parseBackendCfg = (text, fileName) => {
    const lines = [];
    let buf = '';
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.replace(/(^|\s)#.*$/, '').trimEnd();   // 去掉 # 注释
        if (!line) continue;
        if (line.endsWith('\\')) {                              // 处理 \ 续行
            buf += line.slice(0, -1) + ' ';
            continue;
        }
        lines.push((buf + line).trim());
        buf = '';
    }
    if (buf.trim()) lines.push(buf.trim());

    let name = null, mode = null;
    const servers = [];

    for (const line of lines) {
        const toks = line.split(/\s+/);
        switch (toks[0]) {
            case 'backend': name = toks[1]; break;
            case 'mode':    mode = toks[1]; break;
            case 'server':  servers.push(parseServer(toks.slice(1))); break;
            // 其它 HAProxy 指令暂不处理
        }
    }

    return { file: fileName, name, mode, servers };
};

// ------------------------------------------------------------
// 读取所有 mqtt_backend_*.cfg
// ------------------------------------------------------------
const readMqttBackendConfig = () => {
    const backendsDir = path.resolve(
        path.dirname(fileURLToPath(import.meta.url)),
        BACKEND_CONFIG.path
    );
    const matchingFiles = readdirSync(backendsDir)
        .filter(name => name.startsWith('mqtt_backend_') && name.endsWith('.cfg'))
        .sort();

    if (matchingFiles.length === 0) {
        throw new Error(`No mqtt_backend_*.cfg file found in ${backendsDir}`);
    }
    console.log('Using MQTT backend config file matchingFiles:=<', matchingFiles, '>');

    const backends = {};
    for (const file of matchingFiles) {
        console.log('Found MQTT backend config file:=<', file, '>');
        const configContent = readFileSync(path.join(backendsDir, file), 'utf8');
        console.log('Config content:=<', configContent, '>');

        const parsed = parseBackendCfg(configContent, file);

        if (!parsed.name) {
            console.warn(`[MqttBackEnd] ${file}: 缺少 'backend' 指令，跳过`);
            continue;
        }
        if (parsed.servers.length === 0) {
            console.warn(`[MqttBackEnd] ${file}: 没有 'server' 行，跳过`);
            continue;
        }
        const backendAddress = parsed.name.replace(/^mqtt_backend_/, '');
        parsed.nodeId = backendAddress;
        backends[backendAddress] = parsed;
    }
    for (const address of Object.keys(backends)) {
        console.log('Parsed MQTT address:=<', address, '>');
        console.log('Parsed MQTT backend:=<', backends[address], '>');
    }   
    return backends;
};

const BACKENDS = readMqttBackendConfig();


// ------------------------------------------------------------
// base58 解码（行为对齐 Lua 的 base58.decode）
// ------------------------------------------------------------
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_INDEX = new Map([...BASE58_ALPHABET].map((ch, i) => [ch, i]));

function base58Decode(str) {
    if (!str) return new Uint8Array(0);

    // 前导 '1' 每个代表一个 0x00 字节
    let zeros = 0;
    while (zeros < str.length && str[zeros] === '1') zeros++;

    // 缓冲区大小上界：log(58)/log(256) ≈ 0.733
    const size = Math.floor(((str.length - zeros) * 733) / 1000) + 1;
    const b256 = new Uint8Array(size);
    let length = 0;

    for (let i = zeros; i < str.length; i++) {
        let carry = BASE58_INDEX.get(str[i]);
        if (carry === undefined) throw new Error(`invalid base58 char: ${str[i]}`);
        let j = 0;
        for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
            carry += 58 * b256[k];
            b256[k] = carry & 0xff;
            carry = Math.floor(carry / 256);
        }
        length = j;
    }

    // 去掉 b256 中多余的前导 0，再在前面补 zeros 个 0
    let start = 0;
    while (start < size && b256[start] === 0) start++;

    const out = new Uint8Array(zeros + (size - start));
    out.set(b256.subarray(start), zeros);
    return out;
}

// 对齐 Lua 的 base58_to_bytes：解码 Base58 得到完整哈希字节串
function base58ToBytes(s) {
    if (!s) return null;
    let decoded;
    try {
        decoded = base58Decode(s);
    } catch (e) {
        return null;
    }
    if (decoded.length === 0) {
        console.warn(`[MqttBackEnd] base58ToBytes: bad input <${s}>`);
        return null;
    }
    return decoded;
}

// 对齐 Lua 的 calculate_distance：对整个哈希做按字节 XOR，
// 返回与输入等长（左补零对齐）的距离字节串
function calculateDistance(a, b) {
    const aBytes = base58ToBytes(a);
    const bBytes = base58ToBytes(b);
    if (aBytes === null || bBytes === null) return null;
    const len = Math.max(aBytes.length, bBytes.length);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        const ai = i - (len - aBytes.length);
        const bi = i - (len - bBytes.length);
        const av = ai >= 0 ? aBytes[ai] : 0;
        const bv = bi >= 0 ? bBytes[bi] : 0;
        out[i] = av ^ bv;
    }
    return out;
}

// 距离字节串按大端无符号整数比较（逐字节字典序）
function distanceLess(a, b) {
    const len = Math.max(a.length, b.length);
    for (let i = 0; i < len; i++) {
        const ai = i - (len - a.length);
        const bi = i - (len - b.length);
        const av = ai >= 0 ? a[ai] : 0;
        const bv = bi >= 0 ? b[bi] : 0;
        if (av !== bv) return av < bv;
    }
    return false;
}

function distanceToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

// ------------------------------------------------------------
// matchBackendById：对齐 Lua find_closest_backend
// 返回完整 HAProxy backend 名，如 "mqtt_backend_xxx"；未找到返回 null
// ------------------------------------------------------------
const matchBackendById = (peerId) => {
    console.log('[MqttBackEnd] matchBackendById peerId:=<', peerId, '>');
    const backEndIds = Object.keys(BACKENDS);
    console.log('[MqttBackEnd] matchBackendById backEndIds:=<', backEndIds, '>');

    if (!peerId) {
        console.warn('[MqttBackEnd] matchBackendById: empty peerId');
        return null;
    }

    let closestBackend = null;
    let closestDistance = null;

    for (const backendId of backEndIds) {
        const distance = calculateDistance(peerId, backendId);
        if (distance === null) {
            console.warn(
                `[MqttBackEnd] matchBackendById: failed to calculate distance for backendId=<${backendId}>`
            );
            continue;
        }

        console.log(
            `[MqttBackEnd] distance peerId=<${peerId}> backendId=<${backendId}> = ${distanceToHex(distance)}`
        );

        // 比较完整哈希的 XOR 距离（大端无符号）
        if (closestDistance === null || distanceLess(distance, closestDistance)) {
            closestDistance = distance;
            closestBackend = backendId;
        }
    }

    console.log(
        '[MqttBackEnd] matchBackendById closest backend:=<',
        closestBackend,
        '> distance:=<',
        closestDistance === null ? null : distanceToHex(closestDistance),
        '>'
    );

    return BACKENDS[closestBackend];
};

export { matchBackendById };