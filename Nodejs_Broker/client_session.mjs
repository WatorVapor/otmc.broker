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
    this.collect.addClient(clientIdBroker, client);


    if (packet && packet.properties && packet.properties.userProperties) {
      console.log('ClientSessionInternal:handleConnect:packet.properties.userProperties=<', packet.properties.userProperties, '>');
    }

    const challenge = crypto.randomBytes(32).toString('base64');
    console.log('ClientSessionInternal:handleConnect:challenge=<', challenge, '>');
    this.collect.addChallenge(clientIdBroker, challenge);

    const responsePacketObj = {
      cmd: 'auth',
      reasonCode: MQTT_5_REASON_CODE_CONTINUE_AUTH,
      properties: {
        authenticationMethod: 'certchain',
        authenticationData: challenge
      }
    };

    console.log('ClientSessionInternal:handleConnect:responsePacketObj=<', responsePacketObj, '>');
    const authPacket = mqttPacket.generate(responsePacketObj, MQTT_5_OPTION);
    console.log('ClientSessionInternal:handleConnect:authPacket=<', authPacket, '>');
    socket.write(authPacket);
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
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }

    const rawAuthData = props.authenticationData;
    if (!rawAuthData) {
      console.log('ClientSessionInternal:handleAuth:missing authenticationData');
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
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

    console.log('ClientSessionInternal:handleAuth:authData=<', authDataStr, '>');

    let authDataJson;
    try {
      authDataJson = JSON.parse(authDataStr);
    } catch (error) {
      console.log('ClientSessionInternal:handleAuth:invalid authData JSON:', error.message);
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }
    console.log('ClientSessionInternal:handleAuth:authDataJson=<', authDataJson, '>');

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
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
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
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }

    if (!Array.isArray(authDataJson.challenges) || authDataJson.challenges.length === 0) {
      console.log('ClientSessionInternal:handleAuth:missing challenges');
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }

    const challengeHash = cltCert.verifySignature(authDataJson.challenges);
    console.log('ClientSessionInternal:handleAuth:challengeHash=<', challengeHash, '>');
    const verifiedCount = challengeHash instanceof Set ? challengeHash.size : 0;
    if (verifiedCount === 0) {
      console.log('ClientSessionInternal:handleAuth:Signature verification failed');
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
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
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }

    const baseAcl = getAclConfig(spaceBinding, challengeHash);
    let effective;
    try {
      effective = buildEffectiveAclConfig(baseAcl, embeddedAcl, spaceBinding);
    } catch (error) {
      console.error('ClientSessionInternal:handleAuth:failed to build ACL:', error);
      this.sendConnack(socket, MQTT_5_REASON_CODE_NOT_AUTHORIZED);
      return;
    }
    const aclConfig = effective.aclConfig;
    const policy = effective.policy;

    const properties = {
      maximumQoS: SUPPORTED_QOS,
      retainAvailable: false,
      userProperties: {
        acl: JSON.stringify(aclConfig)
      }
    };
    this.acl.addAcl(socket.clientId, aclConfig);
    if (policy) {
      this.access.set(socket.clientId, policy);
    } else {
      this.access.delete(socket.clientId);
    }
    console.log('ClientSessionInternal:handleAuth:properties=<', properties, '>');
    this.sendConnack(socket, MQTT_5_REASON_CODE_SUCCESS, properties, false);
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

  handleSubscribe(socket, packet) {
    const granted = [];
    const policy = this.access.get(socket.clientId);
    const acl = this.acl.getAcl(socket.clientId) || [];

    packet.subscriptions.forEach((sub) => {
      console.log('ClientSessionInternal:handleSubscribe:sub=<', sub, '>');
      let allowed;
      if (policy) {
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

    const policy = this.access.get(socket.clientId);
    const acl = this.acl.getAcl(socket.clientId) || [];
    let ok = false;
    if (policy) {
      const namespaceOk = topicInNamespace(topic, policy.namespace);
      const layerOk = namespaceOk && topicMatchesAny(topic, policy.layerPub);
      const certOk = namespaceOk && (policy.certPub === null || topicMatchesAny(topic, policy.certPub));
      ok = namespaceOk && layerOk && certOk;
      console.log('ClientSessionInternal:handlePublish:policy=<', policy, '> namespaceOk=<', namespaceOk, '> layerOk=<', layerOk, '> certOk=<', certOk, '>');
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
    const pingrespPacket = mqttPacket.generate({
      cmd: 'pingresp'
    }, MQTT_5_OPTION);
    socket.write(pingrespPacket);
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
    T: spaceBinding.T,
    I: spaceBinding.I,
    L: spaceBinding.L,
    sub: embeddedAcl.sub,
    layerPub,
    certPub,
    pub: effectivePub,
    // Reserved for Phase 2 AUTH 0x19 delegation; validated and preserved in
    // Phase 1 but not enforced until re-authentication is implemented.
    delegation: embeddedAcl.delegation,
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
  };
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