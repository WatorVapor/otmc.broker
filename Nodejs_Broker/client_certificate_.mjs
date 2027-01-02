import crypto from 'node:crypto';
import { config } from './config.mjs';
import bs58 from 'bs58';
import { defaultBrokerState } from './broker_state.mjs';
import { extractAclJsonFromCertificate } from './certificate_acl.mjs';


const MAX_TIME_DIFF_MS = 5 * 60 * 1000; // 5 minutes in milliseconds

const publicKeyHashOfCert = (cert) => {
  const pubKeyDer = cert.publicKey.export({ type: 'spki', format: 'der' });
  const hash = crypto.createHash('sha256').update(pubKeyDer).digest('hex');
  return bs58.encode(Buffer.from(hash, 'hex'));
};

class ClientCertificate {
  constructor(clientCert, clientId, collector) {
    this.internal = new ClientCertificateInternal(clientCert, clientId, collector);
  }
  isValid() {
    return this.internal.isValid();
  }
  getPublicKeyHash() {
    return this.internal.getPublicKeyHash();
  }
  verifySignature(challenges) {
    return this.internal.verifySignature(challenges);
  }
  getAclExtensionJson() {
    return this.internal.getAclExtensionJson();
  }
  getSpaceBinding() {
    return this.internal.getSpaceBinding();
  }
  getIntermediatePublicKey() {
    return this.internal.getIntermediatePublicKey();
  }
}

export { ClientCertificate };

class ClientCertificateInternal {
  constructor(clientCert, clientId, collector) {
    this.clientCert = clientCert;
    this.clientId = clientId;
    this.fullChainPem = [];
    this.fullChain = [];
    this.fullChainMap = {}; // keyAddresses 
    this.trustedRootFingerprints = new Set(); // 允许配置多个 root
    this.collect = collector || defaultBrokerState.collect;
    this.chainValidated = false;
  }

  isValid() {
    this.chainValidated = false;
    try {
      if (!this.collectCertFullChain()) return false;
      if (!this.loadCerts())           return false;
      this.chainValidated = this.verifyCertChain();
      return this.chainValidated;
    } catch (err) {
      console.error('ClientCertificateInternal:isValid:error:', err);
      return false;
    }
  }

  collectCertFullChain() {
    const rootCert    = config?.mqtt?.client?.caRoot;
    const trustedCert = config?.mqtt?.client?.caTrusted;

    const rootPem    = this.splitCertChain(rootCert?.toString());
    const trustedPem = this.splitCertChain(trustedCert?.toString());
    const clientPem  = this.splitCertChain(this.clientCert?.toString());

    if (rootPem.length === 0) {
      console.error('ClientCertificateInternal:collectCertFullChain:no caRoot configured');
      return false;
    }

    // 记录配置里的可信根指纹
    this.trustedRootFingerprints.clear();
    for (const pem of rootPem) {
      try {
        const c = new crypto.X509Certificate(Buffer.from(pem));
        this.trustedRootFingerprints.add(c.fingerprint256);
      } catch (err) {
        console.error('collectCertFullChain:bad caRoot pem:', err);
      }
    }
    if (this.trustedRootFingerprints.size === 0) {
      console.error('collectCertFullChain:no parsable caRoot');
      return false;
    }

    this.fullChainPem = [...rootPem, ...trustedPem, ...clientPem];
    return true;
  }

  splitCertChain(certChain) {
    const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
    return certChain?.match(pemRegex) ?? [];
  }

  loadCerts() {
    // 1) 解析 + 按指纹去重
    const byFp = new Map();
    for (const pem of this.fullChainPem) {
      try {
        const c = new crypto.X509Certificate(Buffer.from(pem));
        if (!byFp.has(c.fingerprint256)) byFp.set(c.fingerprint256, c);
      } catch (err) {
        console.error('loadCerts:parse error:', err);
      }
    }
    const certs = [...byFp.values()];
    if (certs.length === 0) return false;

    // 2) 选根：必须自签 **且** 指纹在可信集合里
    const rootIdx = certs.findIndex(
      c => c.subject === c.issuer && this.trustedRootFingerprints.has(c.fingerprint256)
    );
    if (rootIdx === -1) {
      console.error('loadCerts:no trusted self-signed root found');
      return false;
    }

    // 3) 从根向下重建
    const remaining = certs.slice();
    const root = remaining.splice(rootIdx, 1)[0];
    this.fullChain = [root];

    while (remaining.length > 0) {
      const parent = this.fullChain[this.fullChain.length - 1];
      const idx = remaining.findIndex(child => child.checkIssued(parent));
      if (idx === -1) {
        console.error('loadCerts:chain broken at:', parent.subject);
        console.error('loadCerts:orphans:', remaining.map(c => c.subject));
        return false;                     // 不塞，直接失败
      }
      this.fullChain.push(remaining.splice(idx, 1)[0]);
    }

    // 4) 打印链
    console.log('loadCerts:fullChain =', this.fullChain.map(c => c.subject));
    return true;
  }

  verifyCertChain() {
    if (this.fullChain.length < 2) {
      console.error('verifyCertChain:chain too short');
      return false;
    }

    const now = Date.now();
    for (let i = 0; i < this.fullChain.length; i++) {
      const c = this.fullChain[i];
      if (now < c.validFromDate.getTime() || now > c.validToDate.getTime()) {
        console.error('verifyCertChain:expired/not-yet-valid:', c.subject);
        return false;
      }
      if (i === 0) continue;
      const parent = this.fullChain[i - 1];
      // checkIssued 已包含签发者 DN 匹配 + 签名校验
      if (!c.checkIssued(parent)) {
        console.error(
          `verifyCertChain:link[${i}] broken: "${c.subject}" !<- "${parent.subject}"`
        );
        return false;
      }
    }

    // 5) 链尾必须就是传入的 clientCert
    const leafPem = this.splitCertChain(this.clientCert?.toString());
    if (leafPem.length === 0) {
      console.error('verifyCertChain:no clientCert pem');
      return false;
    }
    const expectedLeaf = new crypto.X509Certificate(Buffer.from(leafPem[0]));
    const actualLeaf   = this.fullChain[this.fullChain.length - 1];
    if (actualLeaf.fingerprint256 !== expectedLeaf.fingerprint256) {
      console.error(
        'verifyCertChain:last cert is not clientCert:',
        actualLeaf.subject, '≠', expectedLeaf.subject
      );
      return false;
    }

    return true;
  }
  verifySignature(challenges) {
    if (this.fullChain.length === 0) {
      console.error('verifySignature:chain is empty');
      return false;
    }
    const verifiedKeyAddresses = new Set();
    for(const challenge of challenges) {
      console.log('verifySignature:challenge:=<', challenge,'>');
      const isValid = this.verifySignatureSingle(challenge.data, challenge.signature, challenge.algorithm, this.fullChainMap[challenge.keyAddress]);
      if (!isValid) {
        console.error('verifySignature:challenge invalid for keyAddress=<', challenge.keyAddress, '>');
        continue; // 继续验证下一个 challenge
      }
      verifiedKeyAddresses.add(challenge.keyAddress);
    }
    return verifiedKeyAddresses;
  }

  verifySignatureSingle(dataJson, signatureB64, algorithm, cert) {
    if (!cert) {
      console.error('verifySignatureSingle: cert not found');
      return false;
    }
    console.log('verifySignatureSingle:dataJson=<', dataJson, '>');
    const ischallengeValid = this.collect.hasChallenge(this.clientId, dataJson.challenge);
    console.log('verifySignatureSingle:ischallengeValid=<', ischallengeValid, '>');
    if (!ischallengeValid) {
      console.error('verifySignatureSingle: challenge not found or does not match for clientId=<', this.clientId, '>');
      return false;
    }
    const signedTimestamp = new Date(dataJson.timeStamp);
    console.log('verifySignatureSingle:signedTimestamp=<', signedTimestamp, '>');
    const now = new Date();
    console.log('verifySignatureSingle:now=<', now, '>');
    const timeDiff = Math.abs(now - signedTimestamp);
    const maxTimeDiff = MAX_TIME_DIFF_MS;
    if (timeDiff > maxTimeDiff || typeof timeDiff !== 'number' || isNaN(timeDiff)) {
      console.error('verifySignatureSingle: timestamp is too old or too far in the future');
      return false;
    }
    console.log('verifySignatureSingle:timestamp is valid, timeDiff=<', timeDiff, 'ms>');

    const signature = Buffer.from(signatureB64, 'base64');
    const data = Buffer.from(JSON.stringify(dataJson) , 'utf8');

    const verify = crypto.createVerify(String(algorithm || 'sha256').toLowerCase());
    verify.update(data);
    verify.end();
    const result = verify.verify(cert.publicKey, signature);
    console.log('verifySignatureSingle:result=<', result, '>');
    return result;
  }



  getPublicKeyHash() {
    if (this.fullChain.length === 0) {
      console.error('getPublicKeyHash:chain is empty');
      return null;
    }
    const allHashes = [];
    for (const cert of this.fullChain) {
      const base58Hash = publicKeyHashOfCert(cert);
      allHashes.push(base58Hash);
      this.fullChainMap[base58Hash] = cert; // 将公钥哈希映射到证书
    }
    console.log('getPublicKeyHash:allHashes=<', allHashes, '>');
    return allHashes;
  }

  /**
   * Explicitly identify the deepest three certificates as
   * Top -> Intermediate -> Leaf and verify that binding:
   *   - the chain has a trusted parent above Top;
   *   - Top issued Intermediate and Intermediate issued Leaf;
   *   - Top/Intermediate are CA certificates and Leaf is an end-entity cert;
   *   - T/I/L are the Base58 SHA-256 SPKI hashes of those exact certificates.
   *
   * Returns null when the chain cannot provide a valid Space binding.
   */
  getSpaceBinding() {
    if (!this.chainValidated) {
      console.error('getSpaceBinding:certificate chain is not validated');
      return null;
    }
    if (this.fullChain.length < 4) {
      console.error('getSpaceBinding:chain does not contain a parent above Top');
      return null;
    }
    const n = this.fullChain.length;
    const parent = this.fullChain[n - 4];
    const top = this.fullChain[n - 3];
    const intermediate = this.fullChain[n - 2];
    const leaf = this.fullChain[n - 1];

    const fail = (reason) => {
      console.error('getSpaceBinding:', reason);
      return null;
    };

    if (!parent || !top || !intermediate || !leaf) {
      return fail('missing role certificate');
    }
    if (
      top.fingerprint256 &&
      this.trustedRootFingerprints.has(top.fingerprint256)
    ) {
      return fail('Top must not be the trusted Root CA');
    }
    if (!intermediate.checkIssued(top)) {
      return fail('Top did not issue Intermediate');
    }
    if (!leaf.checkIssued(intermediate)) {
      return fail('Intermediate did not issue Leaf');
    }
    if (!top.checkIssued(parent)) {
      return fail('Top is not issued by the parent certificate in the chain');
    }

    // Real X509Certificate objects always expose `.ca`. Keep the check
    // strict whenever the flag is present (test doubles may omit it).
    if (typeof top.ca === 'boolean' && !top.ca) {
      return fail('Top certificate is not a CA');
    }
    if (typeof intermediate.ca === 'boolean' && !intermediate.ca) {
      return fail('Intermediate certificate is not a CA');
    }
    if (typeof leaf.ca === 'boolean' && leaf.ca) {
      return fail('Leaf certificate must not be a CA');
    }

    const T = publicKeyHashOfCert(top);
    const I = publicKeyHashOfCert(intermediate);
    const L = publicKeyHashOfCert(leaf);
    if (!T || !I || !L) {
      return fail('could not compute T/I/L hashes');
    }
    if (new Set([T, I, L]).size !== 3) {
      return fail('T/I/L hashes must be distinct');
    }
    this.fullChainMap[T] = top;
    this.fullChainMap[I] = intermediate;
    this.fullChainMap[L] = leaf;

    return {
      T,
      I,
      L,
      namespace: T,
      top: T,
      intermediate: I,
      leaf: L,
      topHash: T,
      intermediateHash: I,
      leafHash: L,
      verified: true,
      roles: {
        top: { hash: T, subject: top.subject },
        intermediate: { hash: I, subject: intermediate.subject },
        leaf: { hash: L, subject: leaf.subject },
      },
    };
  }

  /**
   * Public key (KeyObject) of the chain-verified Intermediate certificate for
   * delegation token verification. Returns null unless chainValidated and the
   * T/I/L binding hold, and recomputes H(pubI) to guarantee H(pubI) === I.
   */
  getIntermediatePublicKey() {
    if (!this.chainValidated) {
      return null;
    }
    const binding = this.getSpaceBinding();
    if (!binding || !binding.I) {
      return null;
    }
    const intermediateCert = this.fullChainMap[binding.I];
    if (!intermediateCert || !intermediateCert.publicKey) {
      return null;
    }
    if (publicKeyHashOfCert(intermediateCert) !== binding.I) {
      console.error('getIntermediatePublicKey:SPKI hash mismatch with bound I');
      return null;
    }
    return intermediateCert.publicKey;
  }

  getAclExtensionJson() {
    if (!this.chainValidated || this.fullChain.length < 4) {
      return null;
    }
    if (!this.getSpaceBinding()) {
      return null;
    }
    const top = this.fullChain[this.fullChain.length - 3];
    return extractAclJsonFromCertificate(top);
  }
}
