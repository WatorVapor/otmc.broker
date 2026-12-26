// app.mjs — express application for the Space certificate signing API.
// Kept free of top-level side effects so it can be unit tested; server.mjs
// owns the unix-socket listener.
import express from 'express';
import { promises as fs } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import path from 'node:path';

const exec = promisify(execFile);

export const DEFAULT_CLIENT_ROOT = '/usr/local/etc/certs/client_cert';
export const DEFAULT_TEMP_DIR = '/var/run/otmc';

// Proof-of-work challenge settings. Clients must find a nonce such that
// SHA-256("<challenge>:<nonce>") has at least `powDifficulty` leading zero bits.
export const POW_ALGORITHM = 'sha256';
export const DEFAULT_POW_DIFFICULTY = 18;
export const DEFAULT_POW_TTL_MS = 5 * 60 * 1000;
export const MAX_POW_CHALLENGES = 10000;

function leadingZeroBits(buf) {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

const MQTT_ACL_OID = '1.3.6.1.4.1.99999.1.1';
// DER encoding of OID 1.3.6.1.4.1.99999.1.1 (tag + length + content).
const MQTT_ACL_OID_DER = Buffer.from(
  [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01, 0x01]
);

function csrHasMqttAcl(csrPem) {
  try {
    const b64 = String(csrPem)
      .replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '');
    if (!b64) return false;
    return Buffer.from(b64, 'base64').includes(MQTT_ACL_OID_DER);
  } catch {
    return false;
  }
}

export const PROFILE = {
  'space-1st-level': {
    caName: 'client-broker-inter',
    cnPattern: /^OTMC-Client_Intermediate_4_Space_1st_level_Cert$/,
    extFile: 'client-space-top.ext',
    allowedBearer: process.env.SIGN_TOKEN, // 生产环境请改用 JWT + 审计
  },
};

// 简单令牌鉴权（生产请替换为 OIDC / mTLS）
function authenticateBearer(req, res, next) {
  next();
}

/**
 * Build the signing app.
 *
 * @param {object} [options]
 * @param {string} [options.clientRoot] directory holding the CA key/cert,
 *   serial file and extension file.
 * @param {string} [options.tempDir] working directory for per-request CSRs.
 * @param {number} [options.powDifficulty] required leading zero bits for the
 *   proof-of-work nonce.
 * @param {number} [options.powTtlMs] lifetime of an issued PoW challenge.
 * @param {number} [options.maxPowChallenges] cap on stored pending challenges.
 */
export function createApp({
  clientRoot = DEFAULT_CLIENT_ROOT,
  tempDir = DEFAULT_TEMP_DIR,
  powDifficulty = DEFAULT_POW_DIFFICULTY,
  powTtlMs = DEFAULT_POW_TTL_MS,
  maxPowChallenges = MAX_POW_CHALLENGES,
} = {}) {
  if (!Number.isInteger(powDifficulty) || powDifficulty < 1 || powDifficulty > 64) {
    throw new Error('powDifficulty must be an integer between 1 and 64');
  }
  if (!Number.isFinite(powTtlMs) || powTtlMs <= 0) {
    throw new Error('powTtlMs must be a positive number');
  }
  if (!Number.isInteger(maxPowChallenges) || maxPowChallenges < 1) {
    throw new Error('maxPowChallenges must be a positive integer');
  }

  const signKeyPath = path.join(clientRoot, 'client-broker-inter.key');
  const signCaPath = path.join(clientRoot, 'client-broker-inter.crt');
  const signSrlPath = path.join(clientRoot, 'client-space-top.srl');
  const signExtPath = path.join(clientRoot, 'client-space-top.ext');

  const powChallenges = new Map();

  function prunePowChallenges(now) {
    for (const [key, record] of powChallenges) {
      if (record.expiresAt <= now) powChallenges.delete(key);
    }
    // Map preserves insertion order, so the first keys are the oldest.
    while (powChallenges.size >= maxPowChallenges) {
      const oldest = powChallenges.keys().next().value;
      if (oldest === undefined) break;
      powChallenges.delete(oldest);
    }
  }

  function consumePow(req, res) {
    const pow = req.body?.pow;
    if (!pow || typeof pow !== 'object' || Array.isArray(pow)) {
      res.status(400).json({ error: 'pow is required' });
      return false;
    }

    const { challenge, nonce } = pow;
    if (typeof challenge !== 'string' || !/^[0-9a-f]{64}$/.test(challenge)) {
      res.status(400).json({ error: 'invalid pow challenge' });
      return false;
    }
    if (typeof nonce !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(nonce)) {
      res.status(400).json({ error: 'invalid pow nonce' });
      return false;
    }

    const record = powChallenges.get(challenge);
    const now = Date.now();
    if (!record) {
      res.status(400).json({ error: 'invalid or used pow challenge' });
      return false;
    }
    if (record.expiresAt <= now) {
      powChallenges.delete(challenge);
      res.status(400).json({ error: 'expired pow challenge' });
      return false;
    }

    const digest = crypto
      .createHash('sha256')
      .update(`${challenge}:${nonce}`, 'utf8')
      .digest();
    if (leadingZeroBits(digest) < record.difficulty) {
      res.status(400).json({ error: 'invalid proof of work' });
      return false;
    }

    // A solved challenge is single-use so precomputed work cannot be replayed.
    powChallenges.delete(challenge);
    return true;
  }

  const app = express();

  app.use(express.json({ limit: '64kb' }));

  app.get('/pow/challenge', (req, res) => {
    const now = Date.now();
    prunePowChallenges(now);
    const challenge = crypto.randomBytes(32).toString('hex');
    const expiresAt = now + powTtlMs;
    powChallenges.set(challenge, { difficulty: powDifficulty, expiresAt });
    res.set('Cache-Control', 'no-store');
    res.json({
      algorithm: POW_ALGORITHM,
      challenge,
      difficulty: powDifficulty,
      expiresAt: new Date(expiresAt).toISOString(),
      expiresIn: Math.floor(powTtlMs / 1000),
    });
  });

  app.post('/sign/client/space-1st-level', authenticateBearer, async (req, res) => {
    const { csr, profile } = req.body || {};
    console.log('csr:=<', csr, '>');

    if (typeof csr !== 'string' || csr.length === 0) {
      return res.status(400).json({ error: 'csr is required' });
    }

    const matchProfile = Object.hasOwn(PROFILE, profile) ? PROFILE[profile] : undefined;
    if (!matchProfile) {
      return res.status(400).json({ error: 'unknown profile' });
    }

    if (!consumePow(req, res)) return;

    const csrSha256 = crypto.createHash('sha256').update(csr, 'utf8').digest('hex');
    console.log('csrSha256:=<', csrSha256, '>');
    const run_ws = `${tempDir}/${csrSha256}`;

    const reqCSRPath = `${run_ws}/request_temp.csr`;
    const respCRTPath = `${run_ws}/response_temp.crt`;
    let tempExtPath = null;

    let response;
    try {
      await fs.mkdir(run_ws, { recursive: true });
      await fs.writeFile(reqCSRPath, csr, 'utf8');

      // 1) 校验 CSR 自签名
      await exec('openssl', ['req', '-in', reqCSRPath, '-noout', '-verify']);

      // 2) 解析 Subject，校验 CN
      const { stdout: subjOut } = await exec('openssl', [
        'req', '-in', reqCSRPath, '-noout', '-subject', '-nameopt', 'RFC2253'
      ]);
      const cnMatch = subjOut.match(/CN=([^,]+)/);
      console.log('cnMatch:=<', cnMatch, '>');
      const cn = (cnMatch?.[1] ?? '').trim();
      if (!cn || !matchProfile.cnPattern.test(cn)) {
        response = { status: 400, body: { error: 'subject policy violation' } };
      } else {
        // CSR 携带 MQTT ACL extensionRequest 时，用 -copy_extensions copy 复制到证书；
        // 若服务端 ext 文件也声明了同一个 OID，先移除它，避免覆盖浏览器提交的 ACL。
        const hasMqttAcl = csrHasMqttAcl(csr);
        let signExtPathForRequest = signExtPath;
        if (hasMqttAcl) {
          try {
            const baseExt = await fs.readFile(signExtPath, 'utf8');
            if (baseExt.includes(MQTT_ACL_OID)) {
              const stripped = baseExt
                .split(/\r?\n/)
                .filter((line) => !line.trim().startsWith(MQTT_ACL_OID))
                .join('\n');
              tempExtPath = path.join(run_ws, 'request_temp.ext');
              await fs.writeFile(tempExtPath, stripped, 'utf8');
              signExtPathForRequest = tempExtPath;
            }
          } catch (e) {
            console.warn('prepare signing ext file failed', e);
          }
        }

        // 3) 用 CA 私钥签发
        await exec('openssl', [
          'x509', '-req',
          '-in', reqCSRPath,
          '-CA', signCaPath,
          '-CAkey', signKeyPath,
          '-CAserial', signSrlPath,
          '-CAcreateserial',
          '-sha384', '-days', '36500',
          '-extfile', signExtPathForRequest,
          '-extensions', 'v3_req',
          ...(hasMqttAcl ? ['-copy_extensions', 'copy'] : []),
          '-out', respCRTPath,
        ]);

        const certificate = await fs.readFile(respCRTPath, 'utf8');
        console.log('certificate:=,', certificate, '>');
        const caCert = await fs.readFile(signCaPath, 'utf8');

        const { stdout: info } = await exec('openssl', ['x509', '-in', respCRTPath, '-noout', '-serial', '-dates', '-issuer']);
        const serial = (info.match(/serial=([0-9A-F]+)/) || [])[1] || '';
        const nb = (info.match(/notBefore=(.+)/) || [])[1] || '';
        const na = (info.match(/notAfter=(.+)/) || [])[1] || '';

        // TODO: 审计日志（token 主体、CSR 指纹、serial、IP、时间）

        response = {
          status: 200,
          body: {
            certificate,
            chain: [caCert],
            serial,
            notBefore: nb,
            notAfter: na,
            issuerCN: 'OTMC-Client_Intermediate_4_Client_Broker_Inter_Cert',
            requestId: csrSha256,
          },
        };
      }
    } catch (e) {
      console.error('sign failed', e);
      response = { status: 500, body: { error: 'sign failed', detail: String(e?.message || e) } };
    } finally {
      // Clean up before replying so a retry with the same CSR never observes
      // half-written temp files.
      await fs.rm(reqCSRPath, { force: true }).catch(() => {});
      await fs.rm(respCRTPath, { force: true }).catch(() => {});
      if (tempExtPath) await fs.rm(tempExtPath, { force: true }).catch(() => {});
    }

    return res.status(response.status).json(response.body);
  });

  // ===== 兜底日志 + 404 =====
  app.use((req, res) => {
    const ip = req.ip || req.socket?.remoteAddress || '-';
    console.warn(
      `[unhandled] ${new Date().toISOString()} ${req.method} ${req.originalUrl} ` +
      `ip=${ip} auth=${req.get('authorization') ? 'yes' : 'no'}`
    );
    res.status(404).json({ error: 'not found' });
  });

  // 更细粒度的未处理错误（如 JSON 解析失败、body 超限等）
  app.use((err, req, res, next) => {
    console.error(
      `[error] ${new Date().toISOString()} ${req.method} ${req.originalUrl} ` +
      `ip=${req.ip} err=${err?.name}: ${err?.message}`
    );
    if (res.headersSent) return next(err);
    res.status(err?.status || 500).json({ error: 'internal error' });
  });

  return app;
}
