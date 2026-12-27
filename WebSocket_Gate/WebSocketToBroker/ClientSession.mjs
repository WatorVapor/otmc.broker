// multi-bridge-server.js

import * as CertAuth from './CertAuth.mjs';
import {createNewConnection, releaseConnection, relayMessageToBackend, destoryWorld} from './MqttProxy.mjs';


// ============================================================
// 10. 请求解析辅助
// ============================================================
function parseRequestParams(req) {
    try {
        return new URL(req.url ?? '/', 'ws://localhost').searchParams;
    } catch {
            return null;
        }
}

const handleVerifyClient = (info, done) => {
    const raw = info.req.headers['sec-websocket-protocol'];
    if (!raw || !raw.trim()) {
        console.warn('[verifyClient] handleVerifyClient missing sec-websocket-protocol');
        done(false, 401, 'Missing subprotocol');
        return;
    }
    // console.log('[ClientSession] handleVerifyClient raw:=<', raw, '>');
    const protocols = raw.split(',').map(s => s.trim()).filter(Boolean);
    // console.log('[ClientSession] handleVerifyClient protocols:=<', protocols, '>');
    const {auth, certChain} = CertAuth.parseMqttAuthFromProtocol(protocols);
    // console.log('[ClientSession] handleVerifyClient auth:=<', auth, '>');
    // console.log('[ClientSession] handleVerifyClient certChain:=<', certChain, '>');
    const verifiedChain = typeof CertAuth.verifyMqttAuthChain === 'function'
        ? CertAuth.verifyMqttAuthChain(auth, certChain)
        : (CertAuth.verifyMqttAuth(auth, certChain) ? certChain : null);
    console.log('[ClientSession] handleVerifyClient verifyMqttAuth result:=<', Boolean(verifiedChain), '>');
    if (!verifiedChain) {
        done(false, 4001, 'Unauthorized');
        return;
    }
    // 只用验证通过的证书链计算 backendId，忽略客户端额外塞入/重排的 cert-* 子协议。
    const backendId = CertAuth.calculateMqttBackendId(verifiedChain);
    if (!backendId) {
        console.warn('[ClientSession] handleVerifyClient unable to choose backend from verified chain');
        done(false, 4001, 'Unauthorized');
        return;
    }
    info.req.backEndId = backendId;
    console.log('[ClientSession] handleVerifyClient info.req.backEndId:=<', info.req.backEndId, '>');
    done(true);
}


const handleProtocols = (protocols, request) => {
    // console.log('[ClientSession] handleProtocols protocols=:<',protocols,'>');
    console.log('[ClientSession] handleProtocols request.backEndId:=<', request.backEndId, '>');
    return "mqtt";
}



const handleConnection = (ws, req) => {
    console.log('[ClientSession] handleConnection req.backEndId:=<', req.backEndId, '>');
    const backendId = req.backEndId;
    const connectId = createNewConnection(backendId,ws);
    if (!connectId) {
        ws.close(4003, 'Backend unavailable');
        return;
    }
    req.mqttConnectId = connectId;

    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });

    // ===== 浏览器 -> MQTT =====
    ws.on('message', (data) => {
        const text = Buffer.isBuffer(data) ? data.toString() : String(data);
        console.log('[ClientSession] handleConnection text:=<', text, '>');
        const isRelaySuccess = relayMessageToBackend(backendId, req.mqttConnectId, data);
        if (!isRelaySuccess) {
            console.error('[ClientSession] handleConnection relayMessageToBackend failed');
            ws.close(4004, 'Failed to relay message to backend');
        }
    });

    ws.on('close', () => {
        console.log(`[ClientSession] client disconnected: backend=${backendId}, mqttConnectId=${req.mqttConnectId}`);
        releaseConnection(req.mqttConnectId);
    });

    ws.on('error', (err) => {
        console.error('[ClientSession] error:', err.message)
        releaseConnection(req.mqttConnectId);
    });
};

const clearAllConnection = () => {
    console.log('[ClientSession] clearing all connections...');
    destoryWorld();  
};

export { handleProtocols, handleVerifyClient, handleConnection, clearAllConnection };