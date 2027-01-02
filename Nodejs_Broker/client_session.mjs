import mqttPacket from 'mqtt-packet';
import crypto from 'node:crypto';
import { ClientCertificate } from './client_certificate_.mjs';
import { defaultBrokerState } from './broker_state.mjs';
import { brokerPubSub } from './broker_pubsub.mjs';
import {
  resolveAclExtension,
  resolveDefaultAclExtension,
  resolveSpaceIdentity,
  topicInNamespace,
  filterInNamespace,
  subscriptionAllowed,
  topicMatchesAny,
  intersectFilterLists
} from './certificate_acl.mjs';

const MQTT_5_OPTION = {
  protocolVersion: 5
};
const MQTT_5_REASON_CODE_CONTINUE_AUTH = 0x18;
const MQTT_5_REASON_CODE_RE_AUTHENTICATE = 0x19;
const MQTT_5_REASON_CODE_SUCCESS = 0x00;
const MQTT_5_REASON_CODE_NO_SUBSCRIPTION_EXISTED = 0x11;
const MQTT_5_REASON_CODE_NOT_AUTHORIZED = 0x87;
const MQTT_5_GRANTED_CODE_NOT_AUTHORIZED = 0x87;
// 0x9A (Retain not supported) is only valid in CONNACK/DISCONNECT, not PUBACK/PUBREC.
const MQTT_5_REASON_CODE_RETAIN_NOT_SUPPORTED = MQTT_5_REASON_CODE_NOT_AUTHORIZED;
const MQTT_5_REASON_CODE_UNSPECIFIED_ERROR = 0x80;
// This broker only delivers at QoS 0. QoS 1/2 are accepted and downgraded.
const SUPPORTED_QOS = 0;

const CLIENT_ID_BYTE_LENGTH = 8;
const DEFAULT_DELEGATION_MAX_TTL_SECONDS = 300;
const MAX_DELEGATION_TOKEN_BYTES = 64 * 1024;


class ClientSession {
  constructor(socket, state = defaultBrokerState) {
    this.socket = socket;
    this.internal = new ClientSessionInternal(state);
    this.parser = mqttPacket.parser(MQTT_5_OPTION);

    this.parser.on('packet', (packet) => {
      this.handlePacket(socket, packet);
    });
  }

  handlePacket(socket, packet) {
    switch (packet.cmd) {
      case 'connect':
        this.internal.handleConnect(socket, packet, this);
        break;
      case 'auth':
        this.internal.handleAuth(socket, packet, this);
        break;
      case 'publish':
        this.internal.handlePublish(socket, packet);
        break;
      case 'subscribe':
        this.internal.handleSubscribe(socket, packet);
        break;
      case 'unsubscribe':
        this.internal.handleUnsubscribe(socket, packet);
        break;
      case 'pubrel':
        this.internal.handlePubrel(socket, packet);
        break;
      case 'pingreq':
        this.internal.handlePingreq(socket);
        break;
      case 'disconnect':
        socket.end();
        break;
      default:
        console.log('未处理的包类型packet.cmd:=<', packet.cmd, '>');
    }
  }

  parse(chunk) {
    try {
      this.parser.parse(chunk);
    } catch (error) {
      console.log('Raw data (hex):', chunk.slice(0, 10).toString('hex'));
      console.error('解析 MQTT 包时出错:', error);
    }
  }

  delete(clientId) {
    try {
      this.internal.collect.removeClient(clientId);
      this.internal.collect.removeChallenge(clientId);
      this.internal.acl.removeAcl(clientId);
      this.internal.access.delete(clientId);
      this.internal.collect.removeAccess(clientId);
      const removedTopics = this.internal.topics.removeClient(clientId);
      if (removedTopics && removedTopics.length > 0) {
        brokerPubSub.publishDisconnect(clientId);
      }
    } catch (error) {
      console.error(`删除客户端 ${clientId} 时出错:`, error);
    }
  }
}

export { ClientSession };

class ClientSessionInternal {
  constructor(state = defaultBrokerState) {
    this.collect = state.collect;
    this.topics = state.topics;
    this.acl = state.acl;
    this.access = new Map();
  }

  handleConnect(socket, packet, client) {
    console.log('ClientSessionInternal:handleConnect:packet=<', packet, '>');
    if (packet.will) {
      console.log('ClientSessionInternal:handleConnect:will messages are not supported, rejecting connection');
      this.sendConnack(socket, MQTT_5_REASON_CODE_UNSPECIFIED_ERROR, {
        reasonString: 'Will messages are not supported',
        maximumQoS: SUPPORTED_QOS,
        retainAvailable: false
      });
      return;
    }
    const fromClientId = packet.clientId || `client_${crypto.randomBytes(CLIENT_ID_BYTE_LENGTH).toString('base64url')}`;
    const clientIdBroker = `${fromClientId}_broker_${crypto.randomBytes(CLIENT_ID_BYTE_LENGTH).toString('base64url')}`;
    console.log('ClientSessionInternal:handleConnect:clientId=<', clientIdBroker, '>');
    socket.clientId = clientIdBroker;
    socket.authenticated = false;
    this.collect.addClient(clientIdBroker, client);


    if (packet && packet.properties && packet.properties.userProperties) {
      console.log('ClientSessionInternal:handleConnect:packet.properties.userProperties=<', packet.properties.userProperties, '>');
    }

    this.sendContinueAuthChallenge(socket, 'connect');
  }

  handleAuth(socket, packet) {
    // The pending challenge is single-use: consume it after this AUTH attempt
    // (successful or not) so a captured response cannot be replayed.
    const pendingChallenge = socket.clientId
      ? this.collect.getChallenge(socket.clientId)
      : undefined;
    try {
      this.handleAuthWithChallenge(socket, packet);
    } finally {
      if (socket.clientId && pendingChallenge !== undefined) {
        this.collect.consumeChallenge(socket.clientId, pendingChallenge);
      }
    }
  }

  handleAuthWithChallenge(socket, packet) {
    console.log('ClientSessionInternal:handleAuth:packet=<', packet, '>');
    const props = packet.properties || {};
    if (props.authenticationMethod !== 'certchain') {
      console.log('ClientSessionInternal:handleAuth:unsupported authenticationMethod:', props.authenticationMethod);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Bad authentication method');
      return;
    }

    const rawAuthData = props.authenticationData;
    if (!rawAuthData) {
      console.log('ClientSessionInternal:handleAuth:missing authenticationData');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Missing authentication data');
      return;
    }

    let authDataStr = '';
    if (Buffer.isBuffer(rawAuthData)) {
      authDataStr = rawAuthData.toString('utf8');
    } else if (typeof rawAuthData === 'string') {
      authDataStr = rawAuthData;
    } else {
      authDataStr = String(rawAuthData);
    }

    let authDataJson;
    try {
      authDataJson = JSON.parse(authDataStr);
    } catch (error) {
      console.log('ClientSessionInternal:handleAuth:invalid authData JSON:', error.message);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Invalid authentication data');
      return;
    }
    console.log('ClientSessionInternal:handleAuth:authDataJson=<', authDataJson, '>');

    // Re-authentication (AUTH 0x19) can refresh permissions using a validated
    // delegation token without requiring the original certificate proof again.
    if (packet.reasonCode === MQTT_5_REASON_CODE_RE_AUTHENTICATE) {
      if (!socket.authenticated) {
        console.log('ClientSessionInternal:handleAuth:reauth before initial auth completed');
        this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Re-authentication not allowed');
        return;
      }
      this.handleDelegationRefresh(socket, packet, authDataJson);
      return;
    }

    // After a session is authenticated, 0x18 is treated as a delegation
    // refresh attempt (not an initial cert auth). Clients that need a new
    // challenge-based cert auth must reconnect.
    if (socket.authenticated) {
      console.log('ClientSessionInternal:handleAuth:auth on authenticated session, treating as delegation refresh');
      this.handleDelegationRefresh(socket, packet, authDataJson);
      return;
    }

    this.handleInitialCertAuth(socket, packet, authDataJson);
  }

  handleInitialCertAuth(socket, packet, authDataJson) {
    const clientCert =
      authDataJson.cert ||
      authDataJson.certificate ||
      authDataJson.chain ||
      authDataJson.certChain;

    console.log('ClientSessionInternal:handleAuth:clientCert=<', clientCert, '>');

    const cltCert = new ClientCertificate(clientCert, socket.clientId, this.collect);

    const isValid = cltCert.isValid();
    console.log('ClientSessionInternal:handleAuth:isValid=<', isValid, '>');

    if (!isValid) {
      console.log('ClientSessionInternal:handleAuth:Invalid certificate chain');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Invalid certificate chain');
      return;
    }

    const pubKeyHash = cltCert.getPublicKeyHash();
    console.log('ClientSessionInternal:handleAuth:pubKeyHash=<', pubKeyHash, '>');

    let spaceBinding = null;
    try {
      if (typeof cltCert.getSpaceBinding === 'function') {
        const binding = cltCert.getSpaceBinding();
        if (!binding) {
          throw new Error('certificate chain does not provide a valid T/I/L role binding');
        }
        spaceBinding = resolveSpaceIdentity(binding);
      } else {
        spaceBinding = resolveSpaceIdentity(pubKeyHash);
      }
      if (!Array.isArray(pubKeyHash) || pubKeyHash.length < 4) {
        throw new Error('certificate chain does not provide T/I/L role hashes');
      }
      const deepest3 = pubKeyHash.slice(-3);
      if (
        deepest3[0] !== spaceBinding.T ||
        deepest3[1] !== spaceBinding.I ||
        deepest3[2] !== spaceBinding.L
      ) {
        throw new Error('certificate hashes do not match the verified T/I/L binding');
      }
    } catch (error) {
      console.error('ClientSessionInternal:handleAuth:invalid certificate chain binding:', error);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Invalid certificate binding');
      return;
    }

    if (!Array.isArray(authDataJson.challenges) || authDataJson.challenges.length === 0) {
      console.log('ClientSessionInternal:handleAuth:missing challenges');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Missing challenges');
      return;
    }

    const challengeHash = cltCert.verifySignature(authDataJson.challenges);
    console.log('ClientSessionInternal:handleAuth:challengeHash=<', challengeHash, '>');
    const verifiedCount = challengeHash instanceof Set ? challengeHash.size : 0;
    if (verifiedCount === 0) {
      console.log('ClientSessionInternal:handleAuth:Signature verification failed');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Signature verification failed');
      return;
    }
    let embeddedAcl = null;
    try {
      try {
        const aclExtensionJson = typeof cltCert.getAclExtensionJson === 'function'
          ? cltCert.getAclExtensionJson()
          : null;
        embeddedAcl = (aclExtensionJson !== null && aclExtensionJson !== undefined)
          ? resolveAclExtension(aclExtensionJson, spaceBinding)
          : resolveDefaultAclExtension(spaceBinding);
      } catch (error) {
        console.error('ClientSessionInternal:handleAuth:unreadable certificate ACL extension, using default ACL:', error);
        embeddedAcl = resolveDefaultAclExtension(spaceBinding);
      }
    } catch (error) {
      console.error('ClientSessionInternal:handleAuth:failed to resolve default ACL:', error);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'ACL resolution failed');
      return;
    }

    const baseAcl = getAclConfig(spaceBinding, challengeHash);
    let effective;
    try {
      effective = buildEffectiveAclConfig(baseAcl, embeddedAcl, spaceBinding);
    } catch (error) {
      console.error('ClientSessionInternal:handleAuth:failed to build ACL:', error);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'ACL build failed');
      return;
    }

    this.applyEffectiveAccess(socket, effective, { source: 'cert', reasonCode: packet.reasonCode });
  }

  sendConnack(socket, reasonCode,properties = {}, endSocket = true) {
    const connackPacketObj = {
      cmd: 'connack',
      reasonCode,
      sessionPresent: false,
      properties: properties
    };
    console.log('ClientSessionInternal:sendConnack:connackPacketObj=<', connackPacketObj, '>');
    const connackPacket = mqttPacket.generate(connackPacketObj, MQTT_5_OPTION);
    console.log('ClientSessionInternal:sendConnack:connackPacket=<', connackPacket, '>');
    socket.write(connackPacket);
    if (endSocket) {
      socket.end();
    }
  }

  sendAuth(socket, reasonCode, properties = {}, endSocket = false) {
    const authPacketObj = {
      cmd: 'auth',
      reasonCode,
      properties,
    };
    console.log('ClientSessionInternal:sendAuth:authPacketObj=<', authPacketObj, '>');
    socket.write(mqttPacket.generate(authPacketObj, MQTT_5_OPTION));
    if (endSocket) {
      socket.end();
    }
  }

  failAuth(socket, packet, reasonCode, reasonString) {
    const props = reasonString ? { reasonString } : {};
    if (socket.authenticated) {
      // MQTT 5: failure during re-authentication uses DISCONNECT, not CONNACK.
      this.sendDisconnect(socket, reasonCode, props);
      return;
    }
    this.sendConnack(socket, reasonCode, props, true);
  }

  sendDisconnect(socket, reasonCode, properties = {}) {
    const disconnectObj = {
      cmd: 'disconnect',
      reasonCode,
      properties,
    };
    console.log('ClientSessionInternal:sendDisconnect:disconnectObj=<', disconnectObj, '>');
    try {
      socket.write(mqttPacket.generate(disconnectObj, MQTT_5_OPTION));
    } catch (error) {
      console.error('ClientSessionInternal:sendDisconnect:write failed:', error);
    }
    socket.end();
  }

  sendContinueAuthChallenge(socket, source = 'connect') {
    const challenge = crypto.randomBytes(32).toString('base64');
    console.log('ClientSessionInternal:sendContinueAuthChallenge:challenge=<', challenge, '>, source=<', source, '>');
    this.collect.addChallenge(socket.clientId, challenge);

    const responsePacketObj = {
      cmd: 'auth',
      reasonCode: MQTT_5_REASON_CODE_CONTINUE_AUTH,
      properties: {
        authenticationMethod: 'certchain',
        authenticationData: challenge
      }
    };
    socket.write(mqttPacket.generate(responsePacketObj, MQTT_5_OPTION));
  }

  applyEffectiveAccess(socket, effective, { source = 'cert', reasonCode = MQTT_5_REASON_CODE_SUCCESS } = {}) {
    const aclConfig = effective.aclConfig;
    const policy = effective.policy;
    const properties = {
      maximumQoS: SUPPORTED_QOS,
      retainAvailable: false,
      userProperties: {
        acl: JSON.stringify(aclConfig),
        aclSource: source,
      }
    };

    this.acl.addAcl(socket.clientId, aclConfig);
    if (policy) {
      this.access.set(socket.clientId, policy);
      this.collect.setAccess(socket.clientId, policy);
    } else {
      this.access.delete(socket.clientId);
      this.collect.removeAccess(socket.clientId);
    }
    socket.authenticated = true;
    socket.authSpaceBinding = effective.spaceBinding || null;
    socket.authSource = source;

    if (source === 'delegation' && socket.authenticated) {
      // Re-auth refresh success: respond with AUTH success.
      this.sendAuth(socket, MQTT_5_REASON_CODE_SUCCESS, properties, false);
      console.log('ClientSessionInternal:applyEffectiveAccess:delegation refresh applied for', socket.clientId);
      return;
    }

    this.sendConnack(socket, MQTT_5_REASON_CODE_SUCCESS, properties, false);
    console.log('ClientSessionInternal:applyEffectiveAccess:initial auth applied for', socket.clientId);
  }

  handleDelegationRefresh(socket, packet, authDataJson) {
    const policy = this.access.get(socket.clientId);
    if (!policy) {
      console.log('ClientSessionInternal:handleDelegationRefresh:no existing policy');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'No active session policy');
      return;
    }
    if (!policy.delegation || policy.delegation.allowed !== true) {
      console.log('ClientSessionInternal:handleDelegationRefresh:delegation not allowed by certificate policy');
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Delegation not allowed');
      return;
    }

    const token = this.extractDelegationToken(authDataJson);
    if (!token) {
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Missing delegation token');
      return;
    }

    let parsed;
    try {
      parsed = this.parseAndValidateDelegationToken(token, policy, socket);
    } catch (error) {
      console.error('ClientSessionInternal:handleDelegationRefresh:invalid token:', error.message);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, error.message || 'Invalid delegation token');
      return;
    }

    let effective;
    try {
      effective = buildEffectiveAclConfigFromPolicy(policy, parsed, policy.spaceBinding || socket.authSpaceBinding);
    } catch (error) {
      console.error('ClientSessionInternal:handleDelegationRefresh:failed to apply delegation:', error);
      this.failAuth(socket, packet, MQTT_5_REASON_CODE_NOT_AUTHORIZED, 'Delegation rejected');
      return;
    }

    this.applyEffectiveAccess(socket, effective, { source: 'delegation', reasonCode: packet.reasonCode });
  }

  extractDelegationToken(authDataJson) {
    const candidates = [
      authDataJson.delegationToken,
      authDataJson.delegation_token,
      authDataJson.token,
      authDataJson.delegation && authDataJson.delegation.token,
      authDataJson.auth && authDataJson.auth.token,
      authDataJson.data && authDataJson.data.token,
    ];
    for (const value of candidates) {
      if (typeof value === 'string' && value.trim().length > 0) {
        return value.trim();
      }
      if (value && typeof value === 'object') {
        // Allow embedding the token object directly.
        return JSON.stringify(value);
      }
    }

    // Fallback: the AUTH payload itself may be the delegation token.
    const looksLikeToken = (
      authDataJson &&
      typeof authDataJson === 'object' &&
      (authDataJson.exp !== undefined || authDataJson.ttlSeconds !== undefined || authDataJson.ttl_seconds !== undefined ||
        authDataJson.pub !== undefined || authDataJson.publish !== undefined || authDataJson.subFilters !== undefined ||
        authDataJson.subscribe !== undefined || authDataJson.subscriptions !== undefined)
    );
    if (looksLikeToken) {
      return JSON.stringify(authDataJson);
    }
    return null;
  }

  parseAndValidateDelegationToken(token, policy, socket) {
    let tokenStr = token;
    if (typeof tokenStr !== 'string') {
      tokenStr = JSON.stringify(tokenStr);
    }
    if (Buffer.byteLength(tokenStr, 'utf8') > MAX_DELEGATION_TOKEN_BYTES) {
      throw new Error('Delegation token too large');
    }

    let parsed = null;
    // Accept JSON token or base64url/base64-encoded JSON token.
    try {
      parsed = JSON.parse(tokenStr);
    } catch {
      try {
        const maybeB64 = tokenStr.replace(/-/g, '+').replace(/_/g, '/');
        const padded = maybeB64 + '='.repeat((4 - (maybeB64.length % 4)) % 4);
        const decoded = Buffer.from(padded, 'base64').toString('utf8');
        parsed = JSON.parse(decoded);
      } catch (error) {
        throw new Error('Delegation token is not valid JSON');
      }
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Delegation token must be a JSON object');
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const space = parsed.space || parsed.namespace || parsed.T || parsed.top;
    if (space && space !== policy.namespace) {
      throw new Error('Delegation token space mismatch');
    }

    // Optional subject binding: if present, must match the current session.
    // Do NOT use `sub` here because MQTT/JWT-style payloads may use `sub` for subscribe filters.
    const subject = parsed.subject || parsed.clientId || parsed.client_id;
    if (subject && subject !== socket.clientId) {
      throw new Error('Delegation token subject mismatch');
    }

    const nbf = parseEpochSeconds(parsed.nbf ?? parsed.notBefore);
    if (nbf !== null && nowSec < nbf) {
      throw new Error('Delegation token not yet valid');
    }

    let exp = parseEpochSeconds(parsed.exp ?? parsed.expiresAt ?? parsed.expires_at);
    const iat = parseEpochSeconds(parsed.iat ?? parsed.issuedAt ?? parsed.issued_at);
    const rawTtl = parsed.ttlSeconds ?? parsed.ttl_seconds;
    let ttlSeconds = null;

    if (rawTtl !== undefined && rawTtl !== null) {
      if (!Number.isInteger(rawTtl) || rawTtl <= 0) {
        throw new Error('Delegation token ttlSeconds must be a positive integer');
      }
      ttlSeconds = rawTtl;
      if (exp === null && iat !== null) {
        exp = iat + rawTtl;
      }
      if (exp === null) {
        // No absolute expiry provided; derive a bounded expiry from now.
        exp = nowSec + rawTtl;
      }
    }

    if (exp !== null && nowSec >= exp) {
      throw new Error('Delegation token expired');
    }
    if (exp !== null) {
      ttlSeconds = exp - nowSec;
    }

    // Temporary ACL must be bounded.
    const maxTtl = (policy.delegation && Number.isInteger(policy.delegation.maxTtlSeconds))
      ? policy.delegation.maxTtlSeconds
      : DEFAULT_DELEGATION_MAX_TTL_SECONDS;
    if (exp === null) {
      throw new Error('Delegation token must include exp or ttlSeconds');
    }
    if (ttlSeconds !== null && ttlSeconds > maxTtl + 1) {
      throw new Error('Delegation token TTL exceeds certificate policy');
    }

    const rawPub = parsed.pub ?? parsed.publish ?? (parsed.acl && parsed.acl.pub) ?? parsed.scope;
    const pub = normalizeFilterList(rawPub);
    let subCandidate = parsed.subFilters ?? parsed.subscribe ?? parsed.subscriptions ?? parsed.subs ?? (parsed.acl && parsed.acl.sub);
    if (subCandidate === undefined && parsed.sub !== undefined) {
      // Disambiguate: JWT-style `sub` subject is a plain string; MQTT filter lists are arrays
      // or strings that look like topic filters.
      if (Array.isArray(parsed.sub) || (typeof parsed.sub === 'string' && /[\/#+]/.test(parsed.sub))) {
        subCandidate = parsed.sub;
      }
    }
    const sub = normalizeFilterList(subCandidate);

    if (pub.length === 0 && sub.length === 0) {
      throw new Error('Delegation token must include pub and/or sub filters');
    }

    return { pub, sub, exp, nbf, iat, raw: parsed };
  }

  handleSubscribe(socket, packet) {
    if (this.reapExpiredDelegation(socket)) {
      return;
    }
    const granted = [];
    const policy = this.access.get(socket.clientId);
    const acl = this.acl.getAcl(socket.clientId) || [];

    packet.subscriptions.forEach((sub) => {
      console.log('ClientSessionInternal:handleSubscribe:sub=<', sub, '>');
      let allowed;
      if (policy) {
        // For delegation-refreshed policies, `sub` is already the effective narrowed set.
        allowed = filterInNamespace(sub.topic, policy.namespace) ? policy.sub : [];
      } else {
        allowed = [];
        acl.forEach((aclEntry) => {
          console.log('ClientSessionInternal:handleSubscribe:aclEntry=<', aclEntry, '>');
          if (aclEntry.action === 'all' || aclEntry.action === 'read') {
            allowed.push(aclEntry.topic);
          }
        });
      }
      console.log('ClientSessionInternal:handleSubscribe:allowed=<', allowed, '>');

      let grantedQos = null;
      const withinSpace = !policy || filterInNamespace(sub.topic, policy.namespace);
      if (withinSpace && subscriptionAllowed(sub.topic, allowed)) {
        if ((sub.qos || 0) > SUPPORTED_QOS) {
          console.log(`[Subscribe] ${socket.clientId} 请求 QoS ${sub.qos}，降级为 QoS ${SUPPORTED_QOS}: ${sub.topic}`);
        }
        grantedQos = SUPPORTED_QOS;
        console.log(`[Subscribe] ${socket.clientId} 订阅了: ${sub.topic}`);
        this.topics.addSubscription(sub.topic,socket.clientId);
        brokerPubSub.publishSubscribe(socket.clientId, sub.topic, grantedQos);
      }

      if (grantedQos !== null) {
        granted.push(grantedQos);
      } else {
        // 被拒绝：每个订阅都必须有一个返回码
        granted.push( MQTT_5_GRANTED_CODE_NOT_AUTHORIZED);
        console.log(`[Subscribe] ${socket.clientId} 被拒绝订阅: ${sub.topic}`);
      }
    });

    console.log('ClientSessionInternal:handleSubscribe:granted=<', granted, '>');

    const subackPacket = mqttPacket.generate({
      cmd: 'suback',
      messageId: packet.messageId,
      granted
    }, MQTT_5_OPTION);

    socket.write(subackPacket);
  }

  handleUnsubscribe(socket, packet) {
    const unsubscriptions = packet.unsubscriptions || [];
    if (unsubscriptions.length === 0) {
      console.log('ClientSessionInternal:handleUnsubscribe:no unsubscriptions');
      return;
    }

    const granted = [];

    for (const topic of unsubscriptions) {
      const removed = this.topics.removeSubscription(topic, socket.clientId);
      if (removed) {
        granted.push(MQTT_5_REASON_CODE_SUCCESS);
        console.log(`[Unsubscribe] ${socket.clientId} 取消订阅了: ${topic}`);
        brokerPubSub.publishUnsubscribe(socket.clientId, topic);
      } else {
        granted.push(MQTT_5_REASON_CODE_NO_SUBSCRIPTION_EXISTED);
        console.log(`[Unsubscribe] ${socket.clientId} 未订阅: ${topic}`);
      }
    }

    console.log('ClientSessionInternal:handleUnsubscribe:granted=<', granted, '>');

    const unsubackPacket = mqttPacket.generate({
      cmd: 'unsuback',
      messageId: packet.messageId,
      granted
    }, MQTT_5_OPTION);

    socket.write(unsubackPacket);
  }


  handlePublish(socket, packet) {
    const { topic, payload, messageId } = packet;
    const requestedQos = packet.qos || 0;
    const requestedRetain = Boolean(packet.retain);
    console.log(`[Publish] 来自 ${socket.clientId} -> 主题 [${topic}] qos=${requestedQos} mid=${messageId}: ${payload.toString()}`);

    if (this.reapExpiredDelegation(socket)) {
      return;
    }
    const policy = this.access.get(socket.clientId);
    const acl = this.acl.getAcl(socket.clientId) || [];
    let ok = false;
    if (policy) {
      const namespaceOk = topicInNamespace(topic, policy.namespace);
      if (policy.source === 'delegation') {
        // policy.pub holds the effective temporary publish filters validated
        // against the delegation policy scope during AUTH 0x19 refresh.
        ok = namespaceOk && topicMatchesAny(topic, policy.pub);
        console.log('ClientSessionInternal:handlePublish:delegation policy pub check ok=<', ok, '>');
      } else {
        const layerOk = namespaceOk && topicMatchesAny(topic, policy.layerPub);
        const certOk = namespaceOk && (policy.certPub === null || topicMatchesAny(topic, policy.certPub));
        ok = namespaceOk && layerOk && certOk;
        console.log('ClientSessionInternal:handlePublish:policy=<', policy, '> namespaceOk=<', namespaceOk, '> layerOk=<', layerOk, '> certOk=<', certOk, '>');
      }
    } else {
      const allowed = [];
      acl.forEach((aclEntry) => {
        console.log('ClientSessionInternal:handlePublish:aclEntry=<', aclEntry, '>');
        if (aclEntry.action === 'all' || aclEntry.action === 'write') {
          allowed.push(aclEntry.topic);
        }
      });
      console.log('ClientSessionInternal:handlePublish:allowed=<', allowed, '>');
      // 授权判定
      for (const allowedTopic of allowed) {
        if (matchTopic(topic, allowedTopic)) { ok = true; break; }
      }
    }

    if (ok) {
      if (requestedRetain) {
        console.log(`[Publish] ${socket.clientId} retain 不支持 (retain not supported)，拒绝发布到: ${topic}`);
        if (requestedQos === 1) {
          this.sendPuback(socket, {
            messageId,
            reasonCode: MQTT_5_REASON_CODE_RETAIN_NOT_SUPPORTED,
            properties: { reasonString: 'Retain is not supported' }
          });
        } else if (requestedQos === 2) {
          this.sendPubrec(socket, {
            messageId,
            reasonCode: MQTT_5_REASON_CODE_RETAIN_NOT_SUPPORTED,
            properties: { reasonString: 'Retain is not supported' }
          });
        }
        // qos === 0：没有确认包可携带原因码，只能静默丢弃
        return;
      }

      if (requestedQos > SUPPORTED_QOS) {
        console.log(`[Publish] ${socket.clientId} QoS ${requestedQos} 降级为 QoS ${SUPPORTED_QOS}: ${topic}`);
      }
      console.log(`[Publish] ${socket.clientId} 发布到: ${topic}`);
      this.forwardMessage(topic, payload);
      brokerPubSub.publishMessage({
        topic,
        payload,
        qos: SUPPORTED_QOS,
        retain: false,
        dup: false
      });

      if (requestedQos === 1) {
        this.sendPuback(socket, { messageId, reasonCode: MQTT_5_REASON_CODE_SUCCESS });
      } else if (requestedQos === 2) {
        this.sendPubrec(socket, { messageId, reasonCode: MQTT_5_REASON_CODE_SUCCESS });
      }
      // qos === 0：什么都不回
      return;
    }

    console.log(`[Publish] ${socket.clientId} 被拒绝发布到: ${topic}`);

    if (requestedQos === 1) {
      this.sendPuback(socket, { messageId, reasonCode: MQTT_5_REASON_CODE_NOT_AUTHORIZED });
    } else if (requestedQos === 2) {
      this.sendPubrec(socket, { messageId, reasonCode: MQTT_5_REASON_CODE_NOT_AUTHORIZED });
    }
    // qos === 0：静默丢弃，不要回任何包
  }

  sendPuback(socket, { messageId, reasonCode = MQTT_5_REASON_CODE_SUCCESS, properties }) {
    if (messageId == null) {
      console.warn('sendPuback: 缺少 messageId，跳过（QoS 0 不应调用）');
      return;
    }
    const pubAckObj = { cmd: 'puback', messageId, reasonCode };
    if (properties) {
      pubAckObj.properties = properties;
    }
    console.log('ClientSessionInternal:sendPuback:pubAckObj=<', pubAckObj, '>');
    socket.write(mqttPacket.generate(pubAckObj, MQTT_5_OPTION));
  }

  sendPubrec(socket, { messageId, reasonCode = MQTT_5_REASON_CODE_SUCCESS, properties }) {
    if (messageId == null) return;
    const pubRecObj = { cmd: 'pubrec', messageId, reasonCode };
    if (properties) {
      pubRecObj.properties = properties;
    }
    socket.write(mqttPacket.generate(pubRecObj, MQTT_5_OPTION));
  }

  handlePubrel(socket, packet) {
    const messageId = packet.messageId;
    const pubCompObj = {
      cmd: 'pubcomp',
      messageId,
      reasonCode: MQTT_5_REASON_CODE_SUCCESS
    };
    socket.write(mqttPacket.generate(pubCompObj, MQTT_5_OPTION));
  }
  
  forwardMessage(topic, payload) {
    console.log(`[Forward] 转发消息到主题: ${topic}, 负载: ${payload.toString()}`);
    const clientIds = this.topics.getSubscriptions(topic);
    console.log('ClientSessionInternal:forwardMessage:clientIds=<', clientIds, '>');
    for(const targetClientId of clientIds) {
      const targetClient = this.collect.getClient(targetClientId);
      //console.log('ClientSessionInternal:forwardMessage:targetClient=<', targetClient, '>');
      if(!targetClient || !targetClient.socket) {
        console.log(`[Error] 无法找到客户端 ${targetClientId} 的连接`);
        continue;
      }
      const targetPolicy = targetClient.internal?.access?.get?.(targetClientId);
      if (targetPolicy && !topicInNamespace(topic, targetPolicy.namespace)) {
        console.log(`[Forward] 拒绝跨 Space 投递: ${topic} -> ${targetClientId}`);
        continue;
      }
      const forwardMsg = {
        cmd: 'publish',
        topic,
        payload,
        qos: 0,
        retain: false,
        dup: false
      };
      console.log('ClientSessionInternal:forwardMessage:forwardMsg=<', forwardMsg, '>');
      const pubPacket = mqttPacket.generate(forwardMsg, MQTT_5_OPTION);
      targetClient.socket.write(pubPacket);
      console.log(`└─> 转发给: ${targetClientId}`);
    }
  }


  handlePingreq(socket) {
    this.reapExpiredDelegation(socket);
    const pingrespPacket = mqttPacket.generate({
      cmd: 'pingresp'
    }, MQTT_5_OPTION);
    socket.write(pingrespPacket);
  }

  reapExpiredDelegation(socket) {
    const policy = this.access.get(socket.clientId);
    if (!policy || policy.source !== 'delegation') {
      return false;
    }
    const exp = policy.delegationToken && policy.delegationToken.exp;
    if (!Number.isInteger(exp)) {
      return false;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec < exp) {
      return false;
    }
    console.log(`[Auth] delegation token expired for ${socket.clientId}, revoking delegated access`);
    this.access.delete(socket.clientId);
    this.acl.removeAcl(socket.clientId);
    this.collect.removeAccess(socket.clientId);
    // Keep the connection but require re-auth; next publish/subscribe will fail.
    this.sendDisconnect(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED, {
      reasonString: 'Delegation token expired'
    });
    return true;
  }

}


const getAclConfig = (spaceBinding, challengeHash) => {
  console.log('ClientSessionInternal:getAclConfig:spaceBinding=<', spaceBinding, '>, challengeHash=<', challengeHash, '>');
  if (!spaceBinding || !spaceBinding.T || !spaceBinding.I || !spaceBinding.L || !challengeHash) {
    console.log('ClientSessionInternal:getAclConfig:spaceBinding or challengeHash is missing');
    return [];
  }
  const roles = [
    { hash: spaceBinding.T, path: spaceBinding.T },
    { hash: spaceBinding.I, path: `${spaceBinding.T}/${spaceBinding.I}` },
    { hash: spaceBinding.L, path: `${spaceBinding.T}/${spaceBinding.I}/${spaceBinding.L}` },
  ];

  const aclConfig = []
  for(const { hash, path } of roles) {
    const aclEntry = {
      topic: `${path}/#`,
      action: 'read'
    };
    if(challengeHash.has(hash)) {
      aclEntry.action = 'all';
    }
    console.log('ClientSessionInternal:getAclConfig:aclEntry=<', aclEntry, '>');
    aclConfig.push(aclEntry);
  }
  console.log('ClientSessionInternal:getAclConfig:aclConfig=<', aclConfig, '>');
  return aclConfig;
};

const buildEffectiveAclConfig = (baseAcl, embeddedAcl, spaceBinding) => {
  if (!spaceBinding || embeddedAcl.namespace !== spaceBinding.T) {
    throw new Error('ACL namespace does not match the verified Space Top hash');
  }
  const layerPub = baseAcl
    .filter((entry) => entry.action === 'all' || entry.action === 'write')
    .map((entry) => entry.topic);
  const certPub = embeddedAcl.pub;
  const effectivePub = certPub === null
    ? layerPub
    : intersectFilterLists(layerPub, certPub);

  const policy = {
    namespace: embeddedAcl.namespace,
    spaceBinding,
    T: spaceBinding.T,
    I: spaceBinding.I,
    L: spaceBinding.L,
    sub: embeddedAcl.sub,
    baseSub: embeddedAcl.sub,
    layerPub,
    certPub,
    pub: effectivePub,
    delegation: embeddedAcl.delegation,
    source: 'cert',
  };

  const entries = new Map();
  const addAction = (topic, action) => {
    const existing = entries.get(topic);
    if (!existing) {
      entries.set(topic, { topic, action });
      return;
    }
    if (existing.action !== action) {
      existing.action = 'all';
    }
  };

  for (const baseEntry of baseAcl) {
    const readAllowed = subscriptionAllowed(baseEntry.topic, embeddedAcl.sub);
    const baseWrite = baseEntry.action === 'all' || baseEntry.action === 'write';
    const writeAllowed = baseWrite && subscriptionAllowed(baseEntry.topic, effectivePub);
    if (readAllowed && writeAllowed) addAction(baseEntry.topic, 'all');
    else if (readAllowed) addAction(baseEntry.topic, 'read');
    else if (writeAllowed) addAction(baseEntry.topic, 'write');
  }
  for (const subTopic of embeddedAcl.sub) {
    addAction(subTopic, 'read');
  }
  for (const pubTopic of effectivePub) {
    addAction(pubTopic, 'write');
  }

  return {
    aclConfig: Array.from(entries.values()),
    policy,
    spaceBinding,
  };
};

const isValidFilterInNamespace = (filter, namespace) => {
  if (typeof filter !== 'string' || filter.length === 0 || filter.includes('\0')) {
    return false;
  }
  if (!filterInNamespace(filter, namespace)) {
    return false;
  }
  const levels = filter.split('/');
  for (let i = 0; i < levels.length; i++) {
    const level = levels[i];
    if (level === '#') {
      if (i !== levels.length - 1) return false;
    } else if (level !== '+' && (level.includes('#') || level.includes('+'))) {
      return false;
    }
  }
  return true;
};

const buildEffectiveAclConfigFromPolicy = (basePolicy, delegation, spaceBinding) => {
  if (!basePolicy) {
    throw new Error('Missing base policy');
  }
  const resolvedBinding = spaceBinding || basePolicy.spaceBinding || resolveSpaceIdentity(basePolicy);
  const delegationPolicy = basePolicy.delegation || { allowed: false, scope: null, maxTtlSeconds: null };
  if (delegationPolicy.allowed !== true) {
    throw new Error('Delegation not allowed');
  }

  // Delegation elevates/refreshes the temporary publish ACL up to the Space's
  // delegation policy scope, never above the session's verified {T}/{I}/#.
  // Do NOT intersect with the session's current (e.g. Leaf-only) policy.pub,
  // which would prevent a Leaf from being delegated its Intermediate scope.
  const maxDelegationScope = `${resolvedBinding.T}/${resolvedBinding.I}/#`;
  const delegationScope = delegationPolicy.scope || maxDelegationScope;
  const scopeCeiling = intersectFilterLists([delegationScope], [maxDelegationScope]);
  if (scopeCeiling.length === 0) {
    throw new Error('Delegation policy scope exceeds {T}/{I}/#');
  }

  const requestedSub = Array.isArray(delegation.sub) ? delegation.sub : [];
  const requestedPub = Array.isArray(delegation.pub) ? delegation.pub : [];

  // Each requested filter must be wholly contained in the allowed ceiling;
  // partially-overlapping or out-of-namespace scopes are rejected, not silently trimmed.
  for (const filter of requestedPub) {
    if (!isValidFilterInNamespace(filter, resolvedBinding.T) || !subscriptionAllowed(filter, scopeCeiling)) {
      throw new Error(`Delegation token exceeds allowed scope: ${filter}`);
    }
  }

  // Subscriptions keep their current ACL unless explicitly specified; explicit
  // subscription rules must stay inside the certificate's base subscription ACL.
  const baseSub = Array.isArray(basePolicy.baseSub) ? basePolicy.baseSub : (basePolicy.sub || []);
  for (const filter of requestedSub) {
    if (!isValidFilterInNamespace(filter, resolvedBinding.T) || !subscriptionAllowed(filter, baseSub)) {
      throw new Error(`Delegation token sub filter exceeds certificate ACL: ${filter}`);
    }
  }

  const effectivePub = requestedPub.length > 0
    ? [...new Set(requestedPub)]
    : [...(basePolicy.pub || [])];
  const effectiveSub = requestedSub.length > 0
    ? [...new Set(requestedSub)]
    : [...(basePolicy.sub || [])];

  if (effectivePub.length === 0 && effectiveSub.length === 0) {
    throw new Error('Delegation token must include pub/scope or sub filters');
  }

  const policy = {
    ...basePolicy,
    spaceBinding: resolvedBinding,
    sub: effectiveSub,
    pub: effectivePub,
    source: 'delegation',
    delegationToken: {
      exp: delegation.exp ?? null,
      nbf: delegation.nbf ?? null,
      iat: delegation.iat ?? null,
    },
  };

  return {
    aclConfig: aclConfigFromPolicy(policy),
    policy,
    spaceBinding: resolvedBinding,
  };
};

const aclConfigFromPolicy = (policy) => {
  const entries = new Map();
  const addAction = (topic, action) => {
    const existing = entries.get(topic);
    if (!existing) {
      entries.set(topic, { topic, action });
      return;
    }
    if (existing.action !== action) {
      existing.action = 'all';
    }
  };

  for (const subTopic of policy.sub || []) {
    addAction(subTopic, 'read');
  }
  for (const pubTopic of policy.pub || []) {
    addAction(pubTopic, 'write');
  }
  return Array.from(entries.values());
};

const parseEpochSeconds = (value) => {
  if (value === undefined || value === null || value === '') {
    return null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    // Accept seconds or milliseconds.
    return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return n > 1e12 ? Math.floor(n / 1000) : Math.floor(n);
    }
    const parsed = Date.parse(trimmed);
    if (!Number.isNaN(parsed)) {
      return Math.floor(parsed / 1000);
    }
  }
  return null;
};

const normalizeFilterList = (value) => {
  if (value === undefined || value === null) {
    return [];
  }
  const items = Array.isArray(value) ? value : [value];
  const out = [];
  for (const item of items) {
    if (typeof item !== 'string') {
      continue;
    }
    const trimmed = item.trim();
    if (!trimmed) continue;
    out.push(trimmed);
  }
  return out;
};

const matchTopic = (topic, aclTopic) => {
  const topicLevels = topic.split('/');
  const aclLevels = aclTopic.split('/');

  for (let i = 0; i < aclLevels.length; i++) {
    if (aclLevels[i] === '#') {
      return true;
    }
    if (aclLevels[i] === '+') {
      continue;
    }
    if (topicLevels[i] !== aclLevels[i]) {
      return false;
    }
  }

  return topicLevels.length === aclLevels.length;
};