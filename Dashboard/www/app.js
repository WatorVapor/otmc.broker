        const { createApp, ref, reactive, computed, onMounted, onBeforeUnmount, h, nextTick } = Vue;

        /* =========================================================
         * IndexedDB：leader 优先，缺失时回退 follower
         * ========================================================= */
        const DB_NAME = 'omtc-mtls-keystore';

        const STORE_NAMES = [
            'browser_leader_cert_and_keys',
            'browser_follower_cert_and_keys',
        ];

        const CERT_KEYS = {
            top:   'client-space-top',
            inter: 'client-space-inter',
            leaf:  'client-space-leaf',
        };

        let dbPromise = null;
        function openDb() {
            if (dbPromise) return dbPromise;
            dbPromise = new Promise((resolve, reject) => {
                let req;
                try { req = indexedDB.open(DB_NAME); }
                catch (e) { return reject(e); }
                req.onupgradeneeded = () => {
                    const db = req.result;
                    STORE_NAMES.forEach((name) => {
                        if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
                    });
                };
                req.onsuccess = () => resolve(req.result);
                req.onerror  = () => reject(req.error || new Error('IndexedDB 打开失败'));
                req.onblocked = () => reject(new Error('IndexedDB 打开被其他标签页阻塞'));
            });
            dbPromise.catch(() => { dbPromise = null; });
            return dbPromise;
        }

        async function dbGetFromStore(storeName, key) {
            const db = await openDb();
            if (!db.objectStoreNames.contains(storeName)) return null;
            return new Promise((resolve, reject) => {
                try {
                    const tx = db.transaction(storeName, 'readonly');
                    const req = tx.objectStore(storeName).get(key);
                    req.onsuccess = () => resolve(req.result || null);
                    req.onerror   = () => reject(req.error);
                } catch (e) {
                    reject(e);
                }
            });
        }

        async function dbGetWithFallback(key) {
            const errors = [];
            for (const storeName of STORE_NAMES) {
                try {
                    const rec = await dbGetFromStore(storeName, key);
                    if (rec) return { record: rec, storeName, errors };
                } catch (e) {
                    errors.push(`${storeName}: ${e && e.message ? e.message : e}`);
                }
            }
            return { record: null, storeName: null, errors };
        }

        /* =========================================================
         * 编码工具
         * ========================================================= */
        function pemToDerBytes(pem) {
            const b64 = String(pem)
                .replace(/-----BEGIN [^-]+-----/g, '')
                .replace(/-----END [^-]+-----/g, '')
                .replace(/\s+/g, '');
            const bin = atob(b64);
            const out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
        }

        function bytesToBase64url(bytes) {
            let binary = '';
            const CHUNK = 0x8000;
            for (let i = 0; i < bytes.length; i += CHUNK) {
                binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
            }
            return btoa(binary)
                .replace(/\+/g, '-')
                .replace(/\//g, '_')
                .replace(/=+$/, '');
        }

        function bytesToBase64(bytes) {
            let binary = '';
            const CHUNK = 0x8000;
            for (let i = 0; i < bytes.length; i += CHUNK) {
                binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
            }
            return btoa(binary);
        }

        /* base58（Bitcoin alphabet，与 npm bs58 一致） */
        const BS58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
        function bytesToBase58(bytes) {
            const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
            if (!u8.length) return '';
            let zeros = 0;
            while (zeros < u8.length && u8[zeros] === 0) zeros++;
            const digits = []; // little-endian base58 digits
            for (let i = zeros; i < u8.length; i++) {
                let carry = u8[i];
                for (let j = 0; j < digits.length; j++) {
                    carry += digits[j] << 8;
                    digits[j] = carry % 58;
                    carry = (carry / 58) | 0;
                }
                while (carry > 0) {
                    digits.push(carry % 58);
                    carry = (carry / 58) | 0;
                }
            }
            let result = BS58_ALPHABET[0].repeat(zeros);
            for (let i = digits.length - 1; i >= 0; i--) result += BS58_ALPHABET[digits[i]];
            return result;
        }

        /* Web Crypto 的 ECDSA 签名是 raw (r||s)，Node.js crypto.createSign 输出 DER */
        function rawEcdsaToDer(raw) {
            if (!raw || !raw.length) return raw;
            if (raw[0] === 0x30) return raw; // 已是 DER
            const half = raw.length >>> 1;
            const encInt = (bytes) => {
                let i = 0;
                while (i < bytes.length - 1 && bytes[i] === 0) i++;
                const v = Array.from(bytes.slice(i));
                if (v[0] & 0x80) v.unshift(0);
                return v;
            };
            const r = encInt(raw.slice(0, half));
            const s = encInt(raw.slice(half));
            const contentLen = 2 + r.length + 2 + s.length;
            if (contentLen < 128) {
                return new Uint8Array([0x30, contentLen, 0x02, r.length, ...r, 0x02, s.length, ...s]);
            }
            const lenBytes = [];
            let len = contentLen;
            while (len > 0) { lenBytes.unshift(len & 0xff); len >>>= 8; }
            return new Uint8Array([
                0x30, 0x80 | lenBytes.length, ...lenBytes,
                0x02, r.length, ...r, 0x02, s.length, ...s,
            ]);
        }

        /* ★ 从 X.509 证书 PEM 中提取 SubjectPublicKeyInfo (SPKI) DER
         *   增加 tag 断言，避免 ASN.1 结构异常时静默提取错位。 */
        function extractSpkiDer(certPem) {
            const der = pemToDerBytes(certPem);
            function readTLV(b, o) {
                const start = o;
                const tag = b[o++];
                let len = b[o++];
                if (len & 0x80) {
                    const n = len & 0x7f;
                    len = 0;
                    for (let i = 0; i < n; i++) len = (len << 8) | b[o++];
                }
                return { tag, valueStart: o, valueEnd: o + len, rawStart: start, rawEnd: o + len };
            }
            const expect = (tlv, tag, name) => {
                if (tlv.tag !== tag) {
                    throw new Error(`extractSpkiDer: ${name} 期望 tag=0x${tag.toString(16)}，实际 0x${tlv.tag.toString(16)}`);
                }
                return tlv;
            };

            const cert = expect(readTLV(der, 0), 0x30, 'Certificate');
            const tbs  = expect(readTLV(der, cert.valueStart), 0x30, 'TBSCertificate');

            let o = tbs.valueStart;
            if (der[o] === 0xa0) o = readTLV(der, o).rawEnd; // [0] version
            o = expect(readTLV(der, o), 0x02, 'serialNumber').rawEnd;
            o = expect(readTLV(der, o), 0x30, 'signatureAlgorithm').rawEnd;
            o = expect(readTLV(der, o), 0x30, 'issuer').rawEnd;
            o = expect(readTLV(der, o), 0x30, 'validity').rawEnd;
            o = expect(readTLV(der, o), 0x30, 'subject').rawEnd;
            const spki = expect(readTLV(der, o), 0x30, 'subjectPublicKeyInfo');

            return der.slice(spki.rawStart, spki.rawEnd);
        }

        /* ★ keyAddress = base58(SHA-256(SPKI DER))，与 Node.js 端 getPublicKeyHash 等价
         *   加入缓存：同一张证书的地址在生命周期内不变 */
        const keyAddressCache = new Map();
        async function computeKeyAddressFromCert(certPem) {
            const key = String(certPem);
            if (keyAddressCache.has(key)) return keyAddressCache.get(key);
            const spki = extractSpkiDer(key);
            const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', spki));
            const addr = bytesToBase58(digest);
            keyAddressCache.set(key, addr);
            return addr;
        }

        /* 把字符串转成 mqtt-packet 可写入的二进制对象
         * 浏览器里没有 Buffer 时，用 Uint8Array + copy shim 兼容 mqtt-packet 的 .copy(target, offset) 写入 */
        function toMqttBinary(str) {
            if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
                try { return Buffer.from(str, 'utf8'); } catch (e) { /* fallthrough */ }
            }
            const u8 = new TextEncoder().encode(str);
            if (typeof u8.copy !== 'function') {
                Object.defineProperty(u8, 'copy', {
                    value(target, targetStart = 0) { target.set(this, targetStart); },
                    enumerable: false,
                });
            }
            return u8;
        }

        /* AUTH packet 上的 authenticationData 可能是 Buffer / Uint8Array / string */
        function bytesToStr(b) {
            if (b == null) return '';
            if (typeof b === 'string') return b;
            const u8 = b instanceof Uint8Array ? b : new Uint8Array(b);
            return new TextDecoder().decode(u8);
        }

        /* =========================================================
         * 从 IndexedDB 装载客户端证书链（叶子 + 2 级 CA + 1 级 CA）
         * ★ 同时计算三段 space 地址（与后端 getPublicKeyHash:allHashes 顺序一致：top → inter → leaf）
         * ========================================================= */
        async function loadCertBundle() {
            const [leafRes, interRes, topRes] = await Promise.all([
                dbGetWithFallback(CERT_KEYS.leaf),
                dbGetWithFallback(CERT_KEYS.inter),
                dbGetWithFallback(CERT_KEYS.top),
            ]);
            const leaf  = leafRes.record;
            const inter = interRes.record;
            const top   = topRes.record;

            if (!leaf || !leaf.privateKey) throw new Error('未找到叶子证书私钥');
            if (!leaf.certPem)             throw new Error('叶子证书尚未签发');

            const parts = [leaf.certPem.trim()];
            if (inter && inter.certPem) parts.push(inter.certPem.trim());
            if (top   && top.certPem)   parts.push(top.certPem.trim());

            // ★ 计算 space 地址：top → inter → leaf（与后端 allHashes 顺序一致）
            const [leafAddress, interAddress, topAddress] = await Promise.all([
                computeKeyAddressFromCert(leaf.certPem),
                (inter && inter.certPem) ? computeKeyAddressFromCert(inter.certPem) : Promise.resolve(''),
                (top   && top.certPem)   ? computeKeyAddressFromCert(top.certPem)   : Promise.resolve(''),
            ]);

            return {
                leafPrivateKey: leaf.privateKey,
                leafCertPem: leaf.certPem,
                chainPem: parts.join('\n') + '\n',
                chainPartCount: parts.length,
                // ★ 新增：space 前缀（top / inter / leaf）
                topAddress,
                interAddress,
                leafAddress,
            };
        }

        /* =========================================================
         * 安装 MQTT 5 AUTH 挑战-响应处理器（对应 Node.js 的 handleAuth）
         * ========================================================= */
        function installHandleAuth(client, bundle, addLog) {
            client.handleAuth = (packet, callback) => {
                (async () => {
                    try {
                        const challengeBytes = packet && packet.properties
                            ? packet.properties.authenticationData
                            : null;
                        if (!challengeBytes) {
                            addLog('err', 'handleAuth: AUTH 报文中缺少挑战数据');
                            return callback(new Error('Missing challenge data'));
                        }

                        const challengeStr = bytesToStr(challengeBytes);
                        const challengeMsg = {
                            challenge: challengeStr,
                            timeStamp: new Date().toISOString(),
                        };
                        addLog('info', `handleAuth: 收到挑战 "${challengeStr.slice(0, 48)}${challengeStr.length > 48 ? '…' : ''}"`);

                        // 与 Node.js 端一致：JSON.stringify(challengeMsg) 用 SHA-256 签名
                        const payloadBytes = new TextEncoder().encode(JSON.stringify(challengeMsg));
                        const rawSig = new Uint8Array(
                            await crypto.subtle.sign(
                                { name: 'ECDSA', hash: 'SHA-256' },
                                bundle.leafPrivateKey,
                                payloadBytes
                            )
                        );
                        // Node.js crypto.createSign 输出 DER，这里转换后保持兼容
                        const derSig = rawEcdsaToDer(rawSig);
                        const signatureB64 = bytesToBase64(derSig);

                        const keyAddress = await computeKeyAddressFromCert(bundle.leafCertPem);

                        const challengedMsg = {
                            type: 'client_auth',
                            challenges: [{
                                data: challengeMsg,
                                signature: signatureB64,
                                algorithm: 'SHA256',
                                keyAddress,
                            }],
                            cert: bundle.chainPem,
                        };

                        addLog('info', `handleAuth: 已应答挑战，algorithm=SHA256，keyAddress=${keyAddress.slice(0, 14)}…`);

                        callback(null, {
                            cmd: 'auth',
                            reasonCode: 0x18,
                            properties: {
                                authenticationMethod: 'certchain',
                                authenticationData: toMqttBinary(JSON.stringify(challengedMsg)),
                            },
                        });
                    } catch (e) {
                        addLog('err', `handleAuth 失败: ${e && e.message ? e.message : e}`);
                        callback(e);
                    }
                })();
            };
        }

        /* =========================================================
         * 解析证书 Subject（用于 UI 展示）
         * ========================================================= */
        function quickSubjectFromPem(pem) {
            try {
                const bin = atob(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
                const buf = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
                function readTLV(b, o) {
                    const start = o;
                    const tag = b[o++];
                    let len = b[o++];
                    if (len & 0x80) {
                        const n = len & 0x7f; len = 0;
                        for (let i = 0; i < n; i++) len = (len << 8) | b[o++];
                    }
                    return { tag, valueStart: o, valueEnd: o + len, rawStart: start, rawEnd: o + len };
                }
                const cert = readTLV(buf, 0);
                const tbs  = readTLV(buf, cert.valueStart);
                let off = tbs.valueStart;
                if (buf[off] === 0xa0) off = readTLV(buf, off).rawEnd;
                off = readTLV(buf, off).rawEnd;
                off = readTLV(buf, off).rawEnd;
                off = readTLV(buf, off).rawEnd;
                off = readTLV(buf, off).rawEnd;
                const subject = readTLV(buf, off);
                const OID_SHORT = { '2.5.4.3':'CN','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST','2.5.4.10':'O','2.5.4.11':'OU' };
                function decodeOid(b, tlv) {
                    const bytes = b.subarray(tlv.valueStart, tlv.valueEnd);
                    const parts = []; let v = 0;
                    for (let i = 0; i < bytes.length; i++) {
                        v = (v << 7) | (bytes[i] & 0x7f);
                        if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
                    }
                    if (parts.length) {
                        const first = parts[0];
                        const a = first < 40 ? 0 : first < 80 ? 1 : 2;
                        parts[0] = a; parts.splice(1, 0, first - a * 40);
                    }
                    return parts.join('.');
                }
                function decodeString(tag, bytes) {
                    if (tag === 0x1e) {
                        let s = '';
                        for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
                        return s;
                    }
                    return new TextDecoder().decode(bytes);
                }
                const attrs = [];
                let o = subject.valueStart;
                while (o < subject.valueEnd) {
                    const rdn = readTLV(buf, o);
                    let ao = rdn.valueStart;
                    while (ao < rdn.valueEnd) {
                        const atv = readTLV(buf, ao);
                        const oidTlv = readTLV(buf, atv.valueStart);
                        const valTlv = readTLV(buf, oidTlv.rawEnd);
                        attrs.push({
                            oid: decodeOid(buf, oidTlv),
                            value: decodeString(valTlv.tag, buf.subarray(valTlv.valueStart, valTlv.valueEnd)),
                        });
                        ao = atv.rawEnd;
                    }
                    o = rdn.rawEnd;
                }
                return attrs.map(a => `${OID_SHORT[a.oid] || a.oid}=${a.value}`).join(', ');
            } catch (e) {
                return '';
            }
        }

        /* =========================================================
         * 组装认证令牌：证书链 + 数字签名 → base64url（Sec-WebSocket-Protocol 方式）
         * ========================================================= */
        async function buildAuthToken(clientId) {
            if (!window.crypto || !window.crypto.subtle) {
                throw new Error('当前环境不支持 Web Crypto API（需要 HTTPS 或 localhost）');
            }

            const [leafRes, interRes, topRes] = await Promise.all([
                dbGetWithFallback(CERT_KEYS.leaf),
                dbGetWithFallback(CERT_KEYS.inter),
                dbGetWithFallback(CERT_KEYS.top),
            ]);

            const leaf  = leafRes.record;
            const inter = interRes.record;
            const top   = topRes.record;

            if (!leaf || !leaf.privateKey) {
                throw new Error('未找到叶子证书私钥。请先在「密钥与 CSR 生成器」页面生成并保存叶子证书');
            }
            if (!leaf.certPem) {
                throw new Error('叶子证书尚未签发。请先在证书页面完成「用本机 2 级密钥签发证书」');
            }

            const warnings = [];
            if (!inter || !inter.certPem) warnings.push('缺少 2 级 CA 证书');
            if (!top   || !top.certPem)   warnings.push('缺少 1 级 CA 证书');

            const ts = new Date().toISOString();
            const payload = `${clientId}|${ts}`;
            const payloadBytes = new TextEncoder().encode(payload);

            const sigRaw = new Uint8Array(
                await crypto.subtle.sign(
                    { name: 'ECDSA', hash: 'SHA-384' },
                    leaf.privateKey,
                    payloadBytes
                )
            );

            const chainDer = [pemToDerBytes(leaf.certPem)];
            if (inter && inter.certPem) chainDer.push(pemToDerBytes(inter.certPem));
            if (top   && top.certPem)   chainDer.push(pemToDerBytes(top.certPem));

            const chainB64uList = chainDer.map(bytesToBase64url);

            const token = {
                v: 1,
                alg: 'ECDSA-P384-SHA384',
                ts,
                cid: clientId,
                payload,
                sig: bytesToBase64url(sigRaw),
                chain: chainB64uList,
            };

            const tokenJson = new TextEncoder().encode(JSON.stringify(token));
            const tokenB64u = bytesToBase64url(tokenJson);

            return {
                tokenB64u,
                payload,
                chainLength: chainDer.length,
                chainB64uList,
                warnings,
                tokenBytes: tokenB64u.length,
                leafSubject: quickSubjectFromPem(leaf.certPem),
                sources: {
                    leaf:  leafRes.storeName,
                    inter: interRes.storeName,
                    top:   topRes.storeName,
                },
            };
        }

        const app = createApp({
            setup() {
                const mqMobile = window.matchMedia('(max-width: 768px)');
                const isMobile = ref(mqMobile.matches);

                const collapsed = ref(false);
                const drawerOpen = ref(false);
                const selectedKeys = ref(['overview']);

                const toggleMenu = () => {
                    if (isMobile.value) drawerOpen.value = !drawerOpen.value;
                    else collapsed.value = !collapsed.value;
                };

                const connectForm = reactive({
                    url: 'wss://mqtt-browser.wator.xyz/mqtt',
                    clientId: 'iot_dash_' + Math.random().toString(16).slice(2, 10),
                    username: '',
                    password: '',
                    subTopic: 'iot/demo/sensor/data',
                    pubTopic: 'iot/demo/sensor/control',
                    sessionExpiryInterval: 0,
                });

                const wsConfig = reactive({
                    extraQuery: '',
                    rejectUnauthorized: true,
                    appendCertsAsProtocols: true,
                    // MQTT 5 AUTH 挑战-响应
                    enableHandleAuth: true,
                });

                const certStatus = reactive({
                    loading: false,
                    leafReady: false,
                    interReady: false,
                    topReady: false,
                    leafSubject: '',
                    interSubject: '',
                    topSubject: '',
                    leafSource: '',
                    interSource: '',
                    topSource: '',
                    error: '',
                });

                // ★ 缓存三段 space 地址，用于订阅/发布 Topic 实时预览
                const certAddresses = reactive({ top: '', inter: '', leaf: '' });

                // ★ 连接时加载的证书链（含 top/inter/leaf 地址），供发布 topic 拼接
                const currentCertBundle = ref(null);

                const lastTokenBytes = ref(0);
                const lastCertProtocols = ref([]);
                const lastProtocolBytes = ref(0);
                const signPreviewPayload = ref('');

                /* =========================================================
                 * 签名有效期 + 自动重连调度
                 * ========================================================= */
                const TOKEN_MAX_AGE_MS = 4 * 60 * 1000;
                const RECONNECT_DELAY_MS = 4000;

                let cachedProtocols = null;
                let lastSignAt = 0;
                let reconnectTimer = null;
                let manualClose = false;

                const clearReconnectTimer = () => {
                    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
                };

                const sourceLabel = (store) => {
                    if (!store) return '';
                    return store.includes('leader') ? 'leader' : 'follower';
                };
                const sourceColor = (store) => {
                    if (!store) return 'default';
                    return store.includes('leader') ? 'blue' : 'green';
                };

                /* ★ 实际订阅 Topic 预览：top / inter / leaf / 自定义尾段
                 *   与后端 getPublicKeyHash:allHashes（root → inter → leaf）顺序一致 */
                const buildSubscriptionTopic = (certBundle) => {
                    const custom = String(connectForm.subTopic || '').replace(/^\/+/, '');
                    if (!certBundle) return custom; // 证书缺失时退化为无前缀
                    return [
                        certBundle.topAddress,
                        certBundle.interAddress,
                        certBundle.leafAddress,
                        custom,
                    ].filter(Boolean).join('/');
                };
                const buildSubscriptionSpaceTop = (certBundle) => {
                    if (!certBundle) return '';
                    return `${certBundle.topAddress}/#` || '';
                };

                const fullSubTopicPreview = computed(() => {
                    const custom = String(connectForm.subTopic || '').replace(/^\/+/, '');
                    return [certAddresses.top, certAddresses.inter, certAddresses.leaf, custom]
                        .filter(Boolean).join('/');
                });

                /* ★ 新增：实际发布 Topic 预览
                 *   优先使用连接时的 currentCertBundle，退化为 certAddresses 缓存 */
                const fullPubTopicPreview = computed(() => {
                    const custom = String(connectForm.pubTopic || '').replace(/^\/+/, '');
                    const b = currentCertBundle.value;
                    if (b) {
                        return [b.topAddress, b.interAddress, b.leafAddress, custom]
                            .filter(Boolean).join('/');
                    }
                    return [certAddresses.top, certAddresses.inter, certAddresses.leaf, custom]
                        .filter(Boolean).join('/') || custom;
                });

                const refreshCertStatus = async () => {
                    certStatus.loading = true;
                    certStatus.error = '';
                    try {
                        const [leafRes, interRes, topRes] = await Promise.all([
                            dbGetWithFallback(CERT_KEYS.leaf).catch(() => ({ record: null, storeName: null })),
                            dbGetWithFallback(CERT_KEYS.inter).catch(() => ({ record: null, storeName: null })),
                            dbGetWithFallback(CERT_KEYS.top).catch(() => ({ record: null, storeName: null })),
                        ]);

                        const leaf  = leafRes.record;
                        const inter = interRes.record;
                        const top   = topRes.record;

                        certStatus.leafReady  = !!(leaf && leaf.privateKey && leaf.certPem);
                        certStatus.interReady = !!(inter && inter.certPem);
                        certStatus.topReady   = !!(top && top.certPem);

                        certStatus.leafSubject  = leaf  && leaf.certPem  ? (quickSubjectFromPem(leaf.certPem)  || '(证书已存在)') : '';
                        certStatus.interSubject = inter && inter.certPem ? (quickSubjectFromPem(inter.certPem) || '(证书已存在)') : '';
                        certStatus.topSubject   = top   && top.certPem   ? (quickSubjectFromPem(top.certPem)   || '(证书已存在)') : '';

                        certStatus.leafSource  = certStatus.leafReady  ? (leafRes.storeName  || '') : '';
                        certStatus.interSource = certStatus.interReady ? (interRes.storeName || '') : '';
                        certStatus.topSource   = certStatus.topReady   ? (topRes.storeName   || '') : '';

                        // ★ 同步刷新地址缓存，用于订阅/发布 Topic 预览
                        try {
                            certAddresses.leaf  = leaf  && leaf.certPem  ? await computeKeyAddressFromCert(leaf.certPem)  : '';
                            certAddresses.inter = inter && inter.certPem ? await computeKeyAddressFromCert(inter.certPem) : '';
                            certAddresses.top   = top   && top.certPem   ? await computeKeyAddressFromCert(top.certPem)   : '';
                        } catch (e) {
                            // 地址解析失败不影响状态展示
                            certAddresses.top = certAddresses.inter = certAddresses.leaf = '';
                        }

                        if (!certStatus.leafReady) {
                            certStatus.error = '叶子证书/私钥未就绪，无法生成认证令牌。请先在「密钥与 CSR 生成器」页面完成叶子证书的生成与签发（leader 或 follower store 均可）。';
                        } else if (!certStatus.interReady || !certStatus.topReady) {
                            certStatus.error = '证书链不完整，后端验证时可能失败。建议先在证书页面补齐 2 级/1 级 CA 证书。';
                        }
                    } catch (e) {
                        certStatus.error = 'IndexedDB 读取失败：' + (e && e.message ? e.message : e);
                    } finally {
                        certStatus.loading = false;
                    }
                };

                /* =========================================================
                 * 传输层：WebSocket 端点与选项
                 * ========================================================= */
                const buildWsEndpoint = () => {
                    let url = String(connectForm.url || '').trim();
                    url = url.replace(/^http:\/\//i, 'ws://').replace(/^https:\/\//i, 'wss://');
                    const extra = String(wsConfig.extraQuery || '').replace(/^\?/, '');
                    if (extra) {
                        const sep = url.includes('?') ? '&' : '?';
                        url = `${url}${sep}${extra}`;
                    }
                    return { url, secure: /^wss:\/\//i.test(url) };
                };

                const buildWsProtocols = async () => {
                    const protocols = ['mqtt'];
                    let totalBytes = 'mqtt'.length;
                    let certProtocols = [];

                    try {
                        const auth = await buildAuthToken(connectForm.clientId);

                        const authProto = 'auth.' + auth.tokenB64u;
                        protocols.push(authProto);
                        totalBytes += authProto.length;
                        lastTokenBytes.value = auth.tokenBytes;
                        signPreviewPayload.value = auth.payload;

                        if (wsConfig.appendCertsAsProtocols && auth.chainB64uList && auth.chainB64uList.length) {
                            const labels = ['leaf', 'ca2', 'ca1'];
                            auth.chainB64uList.forEach((b64u, idx) => {
                                const name = 'cert-' + (labels[idx] || (idx + 1));
                                const proto = name + '.' + b64u;
                                protocols.push(proto);
                                totalBytes += proto.length;
                                certProtocols.push({ name, bytes: proto.length });
                            });
                        }
                        lastCertProtocols.value = certProtocols;
                        lastProtocolBytes.value = totalBytes;

                        lastSignAt = Date.now();
                        addLog('info', `签名完成于 ${dayjs(lastSignAt).format('HH:mm:ss')}（有效期 3 分钟）`);

                        addLog('info', `已用叶子私钥签名并附加证书链（${auth.chainLength} 张，token 约 ${auth.tokenBytes} 字节）`);
                        if (certProtocols.length) {
                            addLog('info', `证书链子协议：${certProtocols.map(p => `${p.name}(${p.bytes}B)`).join('，')}`);
                        }
                        addLog('info', `Sec-WebSocket-Protocol 合计约 ${totalBytes} 字节`);

                        const srcParts = [];
                        if (auth.sources.leaf)  srcParts.push(`叶子=${sourceLabel(auth.sources.leaf)}`);
                        if (auth.sources.inter) srcParts.push(`2级CA=${sourceLabel(auth.sources.inter)}`);
                        if (auth.sources.top)   srcParts.push(`1级CA=${sourceLabel(auth.sources.top)}`);
                        if (srcParts.length) addLog('info', `证书来源：${srcParts.join('，')}`);

                        addLog('info', `签名载荷: ${auth.payload}`);
                        if (auth.warnings.length) {
                            addLog('err', `证书链不完整：${auth.warnings.join('；')}`);
                        }
                    } catch (e) {
                        lastSignAt = 0;
                        lastTokenBytes.value = 0;
                        lastCertProtocols.value = [];
                        lastProtocolBytes.value = 'mqtt'.length;
                        signPreviewPayload.value = '';
                        addLog('err', `认证令牌生成失败：${e && e.message ? e.message : e}`);
                        addLog('err', '本次连接将退化为匿名（仅 mqtt 子协议），后端若要求认证会被拒绝');
                    }

                    return protocols;
                };

                /* =========================================================
                 * 协议层：MQTT 5 选项（含 Enhanced Authentication）
                 * ========================================================= */
                const buildMqttOptions = (certBundle) => {
                    const options = {
                        protocolVersion: 5,
                        clean: connectForm.sessionExpiryInterval === 0,
                        connectTimeout: 8000,
                        reconnectPeriod: 0,
                        clientId: connectForm.clientId,
                        properties: {
                            sessionExpiryInterval: Number(connectForm.sessionExpiryInterval) || 0,
                            receiveMaximum: 100,
                        },
                    };

                    // Enhanced Authentication：CONNECT 携带 authenticationMethod / authenticationData
                    if (wsConfig.enableHandleAuth && certBundle) {
                        options.properties.authenticationMethod = 'certchain';
                        options.properties.authenticationData = toMqttBinary(certBundle.chainPem);
                    }

                    if (connectForm.username) options.username = connectForm.username;
                    if (connectForm.password) options.password = connectForm.password;
                    return options;
                };

                const connected = ref(false);
                const connecting = ref(false);
                let mqttClient = null;

                const logs = reactive([]);
                const summary = reactive({ online: 0, offline: 0, alerts: 0, throughput: 0 });

                const timeLabels = ref([]);
                const tempData = ref([]);
                const humData = ref([]);

                const devices = reactive([]);
                const alerts = reactive([]);

                const pubMessage = ref('{"cmd":"led","value":1}');

                const statusColor = (s) => ({ online: 'green', warning: 'orange', offline: 'red' }[s] || 'default');
                const statusText  = (s) => ({ online: '在线', warning: '告警', offline: '离线' }[s] || s);
                const levelColor  = (l) => ({ critical: 'red', warning: 'orange', info: 'blue' }[l] || 'default');
                const levelText   = (l) => ({ critical: '严重', warning: '警告', info: '提示' }[l] || l);

                const addLog = (type, text) => {
                    logs.push({ key: Date.now() + Math.random(), time: dayjs().format('HH:mm:ss'), type, text });
                    if (logs.length > 200) logs.shift();
                };

                const lineRef = ref(null);
                const donutRef = ref(null);
                let lineChart = null;
                let donutChart = null;

                const lineOption = () => {
                    const mobile = isMobile.value;
                    return {
                        tooltip: { trigger: 'axis', confine: true },
                        legend: mobile
                            ? { data: ['温度 (°C)', '湿度 (%)'], top: 0, itemWidth: 14, itemHeight: 8 }
                            : { data: ['温度 (°C)', '湿度 (%)'], top: 0 },
                        grid: mobile
                            ? { left: 40, right: 44, top: 44, bottom: 26 }
                            : { left: 46, right: 52, top: 44, bottom: 30 },
                        xAxis: {
                            type: 'category', boundaryGap: false, data: timeLabels.value,
                            axisLabel: mobile
                                ? { fontSize: 10, color: '#8c8c8c', hideOverlap: true }
                                : { fontSize: 11, color: '#8c8c8c' },
                        },
                        yAxis: mobile
                            ? [
                                { type: 'value', name: '°C', min: 15, max: 40, nameTextStyle: { color: '#8c8c8c', fontSize: 10 }, axisLabel: { fontSize: 10 }, splitLine: { lineStyle: { type: 'dashed' } } },
                                { type: 'value', name: '%',  min: 30, max: 80, nameTextStyle: { color: '#8c8c8c', fontSize: 10 }, axisLabel: { fontSize: 10 }, splitLine: { show: false } },
                              ]
                            : [
                                { type: 'value', name: '°C', min: 15, max: 40, nameTextStyle: { color: '#8c8c8c' }, splitLine: { lineStyle: { type: 'dashed' } } },
                                { type: 'value', name: '%',  min: 30, max: 80, nameTextStyle: { color: '#8c8c8c' }, splitLine: { show: false } },
                              ],
                        series: [
                            {
                                name: '温度 (°C)', type: 'line', smooth: true, symbol: 'none',
                                data: tempData.value,
                                lineStyle: { width: 2, color: '#fa541c' },
                                itemStyle: { color: '#fa541c' },
                                areaStyle: { color: 'rgba(250,84,28,0.10)' },
                            },
                            {
                                name: '湿度 (%)', type: 'line', smooth: true, symbol: 'none', yAxisIndex: 1,
                                data: humData.value,
                                lineStyle: { width: 2, color: '#1677ff' },
                                itemStyle: { color: '#1677ff' },
                                areaStyle: { color: 'rgba(22,119,255,0.10)' },
                            },
                        ],
                    };
                };

                const donutOption = () => {
                    const total = summary.online + summary.offline;
                    const rate = total ? ((summary.online / total) * 100).toFixed(1) : '0.0';
                    return {
                        tooltip: { trigger: 'item', formatter: '{b}: {c} 台 ({d}%)', confine: true },
                        legend: { bottom: 0, icon: 'circle', itemWidth: 8, itemHeight: 8 },
                        title: {
                            text: rate + '%', subtext: '在线率', left: 'center',
                            top: isMobile.value ? '32%' : '34%',
                            textStyle: { fontSize: isMobile.value ? 22 : 26, fontWeight: 600, color: '#1f1f1f' },
                            subtextStyle: { fontSize: 12, color: '#8c8c8c' },
                        },
                        series: [{
                            type: 'pie', radius: ['58%', '78%'], center: ['50%', '44%'],
                            avoidLabelOverlap: false,
                            label: { show: false }, labelLine: { show: false },
                            data: [
                                { value: summary.online || 1,  name: '在线', itemStyle: { color: '#52c41a' } },
                                { value: summary.offline, name: '离线', itemStyle: { color: '#ff4d4f' } },
                            ],
                        }],
                    };
                };

                let rafId = null;
                const handleResize = () => {
                    if (rafId) return;
                    rafId = requestAnimationFrame(() => {
                        rafId = null;
                        if (lineChart) lineChart.resize();
                        if (donutChart) donutChart.resize();
                    });
                };

                const onMediaChange = (e) => {
                    isMobile.value = e.matches;
                    if (!e.matches) drawerOpen.value = false;
                    nextTick(() => {
                        if (lineChart) lineChart.setOption(lineOption(), true);
                        if (donutChart) donutChart.setOption(donutOption(), true);
                        setTimeout(handleResize, 60);
                    });
                };

                /* =========================================================
                 * 自动重连调度
                 * ========================================================= */
                const scheduleReconnect = () => {
                    if (manualClose || reconnectTimer) return;
                    connecting.value = true;
                    reconnectTimer = setTimeout(() => {
                        reconnectTimer = null;
                        if (manualClose) return;
                        connectMQTT();
                    }, RECONNECT_DELAY_MS);
                };

                /* =========================================================
                 * 连接
                 * ========================================================= */
                const connectMQTT = async () => {
                    manualClose = false;
                    clearReconnectTimer();

                    if (mqttClient) {
                        const old = mqttClient;
                        mqttClient = null;
                        try { old.end(true); } catch (e) { /* ignore */ }
                    }

                    connected.value = false;
                    connecting.value = true;

                    const { url: wsUrl, secure } = buildWsEndpoint();

                    const tokenAge = lastSignAt ? Date.now() - lastSignAt : Infinity;
                    const tokenFresh = cachedProtocols && tokenAge <= TOKEN_MAX_AGE_MS;

                    let protocols;
                    if (tokenFresh) {
                        protocols = cachedProtocols;
                        addLog('info', `复用 ${Math.round(tokenAge / 1000)} 秒前的签名（未超过 180 秒，无需重签）`);
                    } else {
                        if (lastSignAt) {
                            addLog('info', `签名已过期（${Math.round(tokenAge / 1000)} 秒 > 180 秒），重新签名`);
                        } else {
                            addLog('info', '首次连接：生成签名');
                        }
                        protocols = await buildWsProtocols();
                        cachedProtocols = protocols;

                        if (manualClose) { connecting.value = false; return; }
                    }

                    /* ★ 无条件加载客户端证书链：
                     *   - 用于订阅/发布 Topic 前缀（top/inter/leaf）
                     *   - 启用 AUTH 时同时用于 CONNECT / handleAuth */
                    let certBundle = null;
                    try {
                        certBundle = await loadCertBundle();
                        currentCertBundle.value = certBundle;
                        // 同步地址缓存，保证订阅/发布预览一致
                        certAddresses.top   = certBundle.topAddress;
                        certAddresses.inter = certBundle.interAddress;
                        certAddresses.leaf  = certBundle.leafAddress;
                        addLog('info', `已加载客户端证书链（${certBundle.chainPartCount} 段）`);
                        addLog('info', 'Space 前缀（与后端 getPublicKeyHash:allHashes 顺序一致）:');
                        addLog('info', `  top   = ${certBundle.topAddress}`);
                        addLog('info', `  inter = ${certBundle.interAddress}`);
                        addLog('info', `  leaf  = ${certBundle.leafAddress}`);
                    } catch (e) {
                        currentCertBundle.value = null;
                        addLog('err', `加载客户端证书失败: ${e && e.message ? e.message : e}（订阅/发布将退化为无前缀 Topic）`);
                    }
                    if (manualClose) { connecting.value = false; return; }

                    const mqttPart = buildMqttOptions(certBundle);

                    const options = {
                        ...mqttPart,
                        createWebsocket: (_url, _defaultSubProtocols, _wsOpts) => {
                            return new WebSocket(_url, protocols);
                        },
                    };

                    addLog('info', `正在连接 ${secure ? 'WSS' : 'WS'} 端点 ${wsUrl} …（MQTT ${mqttPart.protocolVersion}）`);
                    addLog('info', `createWebsocket 将发送 ${protocols.length} 个子协议：` +
                        protocols.map(p => p.length > 40 ? p.slice(0, 20) + '…' + p.slice(-8) : p).join(', '));
                    console.log('connectMQTT::options:=<', options, '>');

                    const client = mqtt.connect(wsUrl, options);
                    mqttClient = client;

                    /* ★ 安装 handleAuth（必须在 AUTH 报文到达前） */
                    if (certBundle && wsConfig.enableHandleAuth) {
                        installHandleAuth(client, certBundle, addLog);
                    }

                    client.on('connect', (connack) => {
                        if (mqttClient !== client) return;
                        connected.value = true;
                        connecting.value = false;

                        let negotiated = '';
                        try {
                            const stream = client.stream;
                            if (stream && stream.protocol) negotiated = stream.protocol;
                        } catch (e) { /* ignore */ }

                        const reasonCode = connack && connack.reasonCode !== undefined ? connack.reasonCode : '—';
                        addLog('info', `MQTT 5 连接成功（${secure ? 'WSS' : 'WS'}）`
                            + `，CONNACK reasonCode=${reasonCode}`
                            + (negotiated ? `，协商子协议: ${negotiated}` : ''));

                        if (connack && connack.properties) {
                            const props = connack.properties;
                            if (props.authenticationMethod) addLog('info', `Broker 认证方式: ${props.authenticationMethod}`);
                            if (props.assignedClientIdentifier) addLog('info', `Broker 分配 ClientID: ${props.assignedClientIdentifier}`);
                            if (props.serverKeepAlive !== undefined) addLog('info', `Broker 指定 KeepAlive: ${props.serverKeepAlive}s`);
                            if (props.maximumQoS !== undefined) addLog('info', `Broker 支持的最大 QoS: ${props.maximumQoS}`);
                            if (props.sessionExpiryInterval !== undefined) addLog('info', `会话过期: ${props.sessionExpiryInterval}s`);
                        }

                        // ★ 订阅 Topic = top/inter/leaf + 自定义尾段
                        const subscriptionTopic = buildSubscriptionTopic(certBundle);
                        addLog('info', `实际订阅 Topic: ${subscriptionTopic}`);

                        client.subscribe(subscriptionTopic, { qos: 0 }, (err, granted) => {
                            if (err) {
                                addLog('err', `订阅失败: ${err.message}`);
                            } else {
                                const reasons = Array.isArray(granted)
                                    ? granted.map(g => `${g.topic}:${g.qos}`).join(', ')
                                    : '';
                                addLog('info', `已订阅 Topic: ${subscriptionTopic}${reasons ? `（${reasons}）` : ''}`);
                            }
                        });
                        const subscriptionSpaceTop = buildSubscriptionSpaceTop(certBundle);
                        client.subscribe(subscriptionSpaceTop, { qos: 0 }, (err, granted) => {
                            if (err) {
                                addLog('err', `订阅失败: ${err.message}`);
                            } else {
                                const reasons = Array.isArray(granted)
                                    ? granted.map(g => `${g.topic}:${g.qos}`).join(', ')
                                    : '';
                                addLog('info', `已订阅 Topic: ${subscriptionTopic}${reasons ? `（${reasons}）` : ''}`);
                            }
                        });
                    });

                    client.on('close', () => {
                        if (mqttClient !== client) return;
                        if (connected.value) addLog('err', 'MQTT 连接已断开');
                        connected.value = false;

                        if (manualClose) {
                            connecting.value = false;
                        } else {
                            addLog('info', `${RECONNECT_DELAY_MS / 1000} 秒后自动重连（超 3 分钟将重新签名）…`);
                            scheduleReconnect();
                        }
                    });

                    client.on('error', (err) => {
                        if (mqttClient !== client) return;
                        const extra = err && err.code !== undefined ? ` (code=${err.code})` : '';
                        addLog('err', `MQTT 错误: ${err.message}${extra}`);
                    });

                    client.on('message', (topic, payload, packet) => {
                        let text;
                        try { text = payload.toString(); }
                        catch (e) { text = '[无法解析的 payload]'; }

                        let userProps = '';
                        if (packet && packet.properties && packet.properties.userProperties) {
                            const ups = packet.properties.userProperties;
                            const list = Object.keys(ups).map(k => `${k}=${ups[k]}`);
                            if (list.length) userProps = ` {${list.join(',')}}`;
                        }
                        addLog('recv', `[${topic}]${userProps} ${text}`);

                        try {
                            const data = JSON.parse(text);
                            handleSensorData(topic, data);
                        } catch (e) { /* 非 JSON */ }
                    });
                };

                const disconnectMQTT = () => {
                    manualClose = true;
                    clearReconnectTimer();
                    if (mqttClient) { mqttClient.end(true); mqttClient = null; }
                    connected.value = false;
                    connecting.value = false;
                    addLog('info', '已主动断开连接');
                };

                const handleSensorData = (topic, data) => {
                    const now = dayjs().format('HH:mm:ss');
                    const temp = data.temperature ?? data.temp ?? data.t;
                    const hum  = data.humidity ?? data.hum ?? data.h;

                    if (temp !== undefined || hum !== undefined) {
                        timeLabels.value.push(now);
                        tempData.value.push(temp !== undefined ? Number(temp) : null);
                        humData.value.push(hum !== undefined ? Number(hum) : null);

                        if (timeLabels.value.length > 20) {
                            timeLabels.value.shift();
                            tempData.value.shift();
                            humData.value.shift();
                        }
                        if (lineChart) {
                            lineChart.setOption({
                                xAxis: { data: timeLabels.value },
                                series: [{ data: tempData.value }, { data: humData.value }],
                            });
                        }
                        summary.throughput = Math.floor(Math.random() * 50) + 50;
                    }

                    if (data.deviceId || data.device_id) {
                        const id = data.deviceId || data.device_id;
                        const existing = devices.find((d) => d.id === id);
                        if (existing) {
                            if (temp !== undefined) existing.temp = Number(temp);
                            if (hum !== undefined) existing.hum = Number(hum);
                            existing.lastSeen = '刚刚';
                            existing.status = data.status || existing.status;
                        } else {
                            devices.push({
                                key: id, id,
                                type: data.type || '传感器',
                                location: data.location || '—',
                                status: data.status || 'online',
                                temp: temp !== undefined ? Number(temp) : null,
                                hum: hum !== undefined ? Number(hum) : null,
                                lastSeen: '刚刚',
                            });
                        }
                        refreshSummary();
                    }

                    if (data.alert) {
                        alerts.unshift({
                            key: Date.now(),
                            level: data.alertLevel || data.alert_level || 'info',
                            device: data.deviceId || data.device_id || '—',
                            message: data.alert,
                            time: now,
                        });
                        if (alerts.length > 20) alerts.pop();
                        summary.alerts = alerts.length;
                    }
                };

                const refreshSummary = () => {
                    const total = devices.length;
                    const online = devices.filter((d) => d.status === 'online').length;
                    summary.online = online;
                    summary.offline = total - online;
                    if (donutChart) donutChart.setOption(donutOption());
                };

                /* ★ 新增：发布 Topic 同样需要拼接 top/inter/leaf 前缀，与订阅保持一致的 space 上下文 */
                const buildPublishTopic = (bundle) => {
                    const custom = String(connectForm.pubTopic || '').replace(/^\/+/, '');
                    const b = bundle || currentCertBundle.value;
                    if (!b) return custom;
                    return [b.topAddress, b.interAddress, b.leafAddress, custom]
                        .filter(Boolean).join('/');
                };

                const publishMessage = () => {
                    if (!mqttClient || !connected.value) {
                        addLog('err', '未连接，无法发布');
                        return;
                    }

                    // ★ 关键修复：与订阅一致，发布也拼 top/inter/leaf 前缀
                    const topic = buildPublishTopic(currentCertBundle.value);

                    if (!currentCertBundle.value) {
                        addLog('err', '证书链未加载，发布 Topic 无 space 前缀，后端 ACL 会拒绝');
                    }
                    addLog('info', `实际发布 Topic: ${topic}`);

                    mqttClient.publish(topic, pubMessage.value, {
                        qos: 0,
                        properties: {
                            userProperties: { source: 'iot-dashboard' },
                            payloadFormatIndicator: true,
                            contentType: 'application/json',
                        },
                    }, (err) => {
                        if (err) addLog('err', `发布失败: ${err.message}`);
                        else addLog('send', `[${topic}] ${pubMessage.value}`);
                    });
                };

                let resizeObserver = null;

                onMounted(async () => {
                    lineChart = echarts.init(lineRef.value);
                    lineChart.setOption(lineOption());

                    donutChart = echarts.init(donutRef.value);
                    donutChart.setOption(donutOption());

                    window.addEventListener('resize', handleResize);
                    window.addEventListener('orientationchange', handleResize);

                    if (mqMobile.addEventListener) mqMobile.addEventListener('change', onMediaChange);
                    else if (mqMobile.addListener) mqMobile.addListener(onMediaChange);

                    if (window.ResizeObserver) {
                        resizeObserver = new ResizeObserver(() => handleResize());
                        if (lineRef.value) resizeObserver.observe(lineRef.value);
                        if (donutRef.value) resizeObserver.observe(donutRef.value);
                    }

                    await refreshCertStatus();
                    await connectMQTT();
                });

                onBeforeUnmount(() => {
                    manualClose = true;
                    clearReconnectTimer();

                    window.removeEventListener('resize', handleResize);
                    window.removeEventListener('orientationchange', handleResize);

                    if (mqMobile.removeEventListener) mqMobile.removeEventListener('change', onMediaChange);
                    else if (mqMobile.removeListener) mqMobile.removeListener(onMediaChange);

                    if (resizeObserver) { resizeObserver.disconnect(); resizeObserver = null; }
                    if (rafId) { cancelAnimationFrame(rafId); rafId = null; }

                    if (lineChart) lineChart.dispose();
                    if (donutChart) donutChart.dispose();
                    if (mqttClient) mqttClient.end(true);
                });

                const columns = [
                    { title: '设备 ID', dataIndex: 'id', key: 'id', width: 110 },
                    { title: '类型', dataIndex: 'type', key: 'type' },
                    { title: '位置', dataIndex: 'location', key: 'location' },
                    {
                        title: '状态', key: 'status', width: 100,
                        render: ({ record }) =>
                            h(antd.Tag, { color: statusColor(record.status) }, () => statusText(record.status)),
                    },
                    {
                        title: '温度', key: 'temp', width: 90,
                        render: ({ record }) => record.temp !== null
                            ? `${record.temp} °C`
                            : h('span', { style: 'color:#bfbfbf;' }, '—'),
                    },
                    {
                        title: '湿度', key: 'hum', width: 90,
                        render: ({ record }) => record.hum !== null
                            ? `${record.hum} %`
                            : h('span', { style: 'color:#bfbfbf;' }, '—'),
                    },
                    { title: '最后心跳', dataIndex: 'lastSeen', key: 'lastSeen', width: 110 },
                ];

                return {
                    collapsed, drawerOpen, selectedKeys, toggleMenu, isMobile,
                    connectForm, wsConfig,
                    certStatus, refreshCertStatus,
                    sourceLabel, sourceColor,
                    lastTokenBytes, lastCertProtocols, lastProtocolBytes, signPreviewPayload,
                    fullSubTopicPreview,
                    fullPubTopicPreview,   // ★ 新增
                    connected, connecting,
                    logs, summary, devices, alerts, columns,
                    pubMessage, lineRef, donutRef,
                    statusColor, statusText, levelColor, levelText,
                    connectMQTT, disconnectMQTT, publishMessage,
                };
            },
        });

        app.use(antd);
        app.mount('#app');
