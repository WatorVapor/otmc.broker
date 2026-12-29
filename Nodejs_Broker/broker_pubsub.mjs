import mqttPacket from 'mqtt-packet';
import { defaultBrokerState } from './broker_state.mjs';
import { topicInNamespace } from './certificate_acl.mjs';

const MQTT_5_OPTION = {
  protocolVersion: 5
};

const BROKER_SUBSCRIPTION_CHANNEL = 'otmc:broker:subscription:update';
const BROKER_MESSAGE_CHANNEL = 'otmc:broker:message:forward';
const SUPPORTED_QOS = 0;

let localInstanceCounter = 0;
const nextLocalNodeId = () => `local-broker-${process.pid}-${Date.now()}-${++localInstanceCounter}`;

const normalizePayload = (payload) => {
  if (Buffer.isBuffer(payload)) {
    return payload;
  }
  if (payload instanceof Uint8Array) {
    return Buffer.from(payload);
  }
  if (typeof payload === 'string') {
    return Buffer.from(payload);
  }
  if (payload == null) {
    return Buffer.alloc(0);
  }
  return Buffer.from(String(payload));
};

const decodePayload = (message) => {
  if (Buffer.isBuffer(message.payload)) {
    return message.payload;
  }
  if (message.payload instanceof Uint8Array) {
    return Buffer.from(message.payload);
  }
  if (typeof message.payloadBase64 === 'string') {
    return Buffer.from(message.payloadBase64, 'base64');
  }
  if (typeof message.payload === 'string') {
    if (message.payloadEncoding === 'base64' || message.payloadEncoding === 'base64url') {
      return Buffer.from(message.payload, message.payloadEncoding);
    }
    return Buffer.from(message.payload);
  }
  if (Array.isArray(message.payload)) {
    return Buffer.from(message.payload);
  }
  return Buffer.alloc(0);
};

/**
 * MQTT topic filter matching (`+` single level, `#` multi level suffix).
 */
const topicMatchesFilter = (topic, filter) => {
  if (typeof topic !== 'string' || typeof filter !== 'string') {
    return false;
  }
  const topicLevels = topic.split('/');
  const filterLevels = filter.split('/');

  for (let i = 0; i < filterLevels.length; i += 1) {
    const filterLevel = filterLevels[i];
    if (filterLevel === '#') {
      return i === filterLevels.length - 1;
    }
    if (i >= topicLevels.length) {
      return false;
    }
    if (filterLevel === '+') {
      continue;
    }
    if (filterLevel !== topicLevels[i]) {
      return false;
    }
  }
  return topicLevels.length === filterLevels.length;
};

/**
 * Deliver a broker message to subscribers connected to this broker process.
 */
const deliverToLocalSubscribers = (topic, payload, meta = {}, state = defaultBrokerState) => {
  const clientTopic = state.topics;
  const collector = state.collect;
  const clientIds = clientTopic.getSubscriptions(topic);
  const deliveredClients = new Set();

  for (const clientId of clientIds) {
    if (deliveredClients.has(clientId)) {
      continue;
    }
    const targetClient = collector.getClient(clientId);
    if (!targetClient || !targetClient.socket) {
      console.log(`[BrokerPubSub] 无法找到客户端 ${clientId} 的连接`);
      continue;
    }
    if (targetClient.socket.destroyed || targetClient.socket.writable === false) {
      continue;
    }
    const targetPolicy = targetClient.internal?.access?.get?.(clientId);
    if (targetPolicy && !topicInNamespace(topic, targetPolicy.namespace)) {
      console.log(`[BrokerPubSub] 拒绝跨 Space 本地投递: ${topic} -> ${clientId}`);
      continue;
    }

    const forwardMessage = {
      cmd: 'publish',
      topic,
      payload: normalizePayload(payload),
      qos: SUPPORTED_QOS,
      retain: false,
      dup: false
    };
    try {
      const packet = mqttPacket.generate(forwardMessage, MQTT_5_OPTION);
      targetClient.socket.write(packet);
      deliveredClients.add(clientId);
      console.log(`[BrokerPubSub] 跨 Broker 转发给: ${clientId}`);
    } catch (error) {
      console.error(`[BrokerPubSub] 转发给 ${clientId} 失败:`, error);
    }
  }

  return deliveredClients.size;
};

class BrokerPubSub {
  constructor(options = {}) {
    this.nodeId = options.nodeId || nextLocalNodeId();
    this.transport = options.transport || null;
    this.localDeliver = options.localDeliver || null;
    this.remoteSubscriptions = new Map();
    this._subscribedTransport = null;
  }

  setNodeId(nodeId) {
    if (nodeId) {
      this.nodeId = nodeId;
    }
    return this;
  }

  setTransport(transport) {
    if (this.transport !== transport) {
      this._subscribedTransport = null;
    }
    this.transport = transport || null;
    return this;
  }

  setLocalDeliver(handler) {
    this.localDeliver = typeof handler === 'function' ? handler : null;
    return this;
  }

  /**
   * Subscribe to the Redis Pub/Sub channels used for cross-broker sync.
   * Requires the transport to expose `subscribe(channel, callback)`.
   */
  async subscribe() {
    const transport = this.transport;
    if (!transport || typeof transport.subscribe !== 'function') {
      return false;
    }
    if (this._subscribedTransport === transport) {
      return true;
    }

    await transport.subscribe(BROKER_SUBSCRIPTION_CHANNEL, (message) => {
      this.handleSubscriptionMessage(message);
    });
    await transport.subscribe(BROKER_MESSAGE_CHANNEL, (message) => {
      this.handleMessage(message);
    });
    this._subscribedTransport = transport;
    return true;
  }

  _emit(channel, envelope) {
    const transport = this.transport;
    if (!transport || typeof transport.publish !== 'function') {
      return Promise.resolve(false);
    }

    let result;
    try {
      result = transport.publish(channel, JSON.stringify(envelope));
    } catch (error) {
      console.error(`[BrokerPubSub] 发布到 ${channel} 失败:`, error);
      return Promise.resolve(false);
    }

    return Promise.resolve(result).then(
      () => true,
      (error) => {
        console.error(`[BrokerPubSub] 发布到 ${channel} 失败:`, error);
        return false;
      }
    );
  }

  publishSubscriptionChange({ action, clientId, topic, qos } = {}) {
    const envelope = {
      type: 'subscription',
      action,
      nodeId: this.nodeId,
      clientId
    };
    if (topic !== undefined) {
      envelope.topic = topic;
    }
    if (qos !== undefined) {
      envelope.qos = SUPPORTED_QOS;
    }
    return this._emit(BROKER_SUBSCRIPTION_CHANNEL, envelope);
  }

  publishSubscribe(clientId, topic, qos = 0) {
    return this.publishSubscriptionChange({
      action: 'subscribe',
      clientId,
      topic,
      qos
    });
  }

  publishUnsubscribe(clientId, topic) {
    return this.publishSubscriptionChange({
      action: 'unsubscribe',
      clientId,
      topic
    });
  }

  publishDisconnect(clientId) {
    return this.publishSubscriptionChange({
      action: 'disconnect',
      clientId
    });
  }

  publishMessage({ topic, payload, qos = 0, retain = false, dup = false } = {}) {
    if ((qos || 0) > SUPPORTED_QOS || retain) {
      console.log(`[BrokerPubSub] QoS ${qos || 0} 降级为 QoS ${SUPPORTED_QOS}，retain 不支持 (not supported)，按普通 QoS 0 消息转发`);
    }
    const payloadBuffer = normalizePayload(payload);
    const envelope = {
      type: 'message',
      nodeId: this.nodeId,
      topic,
      payload: payloadBuffer.toString('base64'),
      payloadEncoding: 'base64',
      qos: SUPPORTED_QOS,
      retain: false,
      dup: false
    };
    return this._emit(BROKER_MESSAGE_CHANNEL, envelope);
  }

  _parseMessage(message) {
    if (Buffer.isBuffer(message)) {
      message = message.toString('utf8');
    } else if (message instanceof Uint8Array) {
      message = Buffer.from(message).toString('utf8');
    }

    if (typeof message === 'string') {
      try {
        return JSON.parse(message);
      } catch (error) {
        console.error('[BrokerPubSub] 无法解析 Pub/Sub 消息:', error.message);
        return null;
      }
    }
    if (message && typeof message === 'object') {
      return message;
    }
    return null;
  }

  _addRemoteSubscription(nodeId, clientId, topic) {
    let brokerSubscriptions = this.remoteSubscriptions.get(nodeId);
    if (!brokerSubscriptions) {
      brokerSubscriptions = new Map();
      this.remoteSubscriptions.set(nodeId, brokerSubscriptions);
    }
    let topics = brokerSubscriptions.get(clientId);
    if (!topics) {
      topics = new Set();
      brokerSubscriptions.set(clientId, topics);
    }
    topics.add(topic);
  }

  _removeRemoteSubscription(nodeId, clientId, topic) {
    const brokerSubscriptions = this.remoteSubscriptions.get(nodeId);
    if (!brokerSubscriptions) {
      return false;
    }
    const topics = brokerSubscriptions.get(clientId);
    if (!topics) {
      return false;
    }
    const removed = topics.delete(topic);
    if (topics.size === 0) {
      brokerSubscriptions.delete(clientId);
    }
    if (brokerSubscriptions.size === 0) {
      this.remoteSubscriptions.delete(nodeId);
    }
    return removed;
  }

  _removeRemoteClient(nodeId, clientId) {
    const brokerSubscriptions = this.remoteSubscriptions.get(nodeId);
    if (!brokerSubscriptions) {
      return false;
    }
    const removed = brokerSubscriptions.delete(clientId);
    if (brokerSubscriptions.size === 0) {
      this.remoteSubscriptions.delete(nodeId);
    }
    return removed;
  }

  applySubscriptionEvent(event) {
    if (!event || typeof event !== 'object') {
      return false;
    }
    if (Array.isArray(event)) {
      let applied = false;
      for (const item of event) {
        if (this.applySubscriptionEvent(item)) {
          applied = true;
        }
      }
      return applied;
    }

    const nodeId = event.nodeId || event.brokerId || event.source;
    if (!nodeId || nodeId === this.nodeId) {
      return false;
    }

    const action = String(event.action || '').toLowerCase();
    const clientId = event.clientId;

    if (action === 'subscribe' || action === 'subscription:add' || action === 'add') {
      if (!clientId || typeof event.topic !== 'string') {
        return false;
      }
      this._addRemoteSubscription(nodeId, clientId, event.topic);
      return true;
    }

    if (action === 'unsubscribe' || action === 'subscription:remove' || action === 'remove') {
      if (!clientId || typeof event.topic !== 'string') {
        return false;
      }
      return this._removeRemoteSubscription(nodeId, clientId, event.topic);
    }

    if (action === 'disconnect' || action === 'offline') {
      if (!clientId) {
        return false;
      }
      return this._removeRemoteClient(nodeId, clientId);
    }

    if (action === 'sync') {
      if (!clientId) {
        return false;
      }
      this._removeRemoteClient(nodeId, clientId);
      const topics = Array.isArray(event.topics) ? event.topics : [];
      let applied = false;
      for (const topic of topics) {
        if (typeof topic === 'string') {
          this._addRemoteSubscription(nodeId, clientId, topic);
          applied = true;
        }
      }
      return applied;
    }

    return false;
  }

  handleSubscriptionMessage(message) {
    const event = this._parseMessage(message);
    if (!event) {
      return false;
    }
    const applied = this.applySubscriptionEvent(event);
    if (applied) {
      console.log(`[BrokerPubSub] 同步远端订阅关系:`, event);
    }
    return applied;
  }

  handleMessage(message) {
    const event = this._parseMessage(message);
    if (!event || typeof event !== 'object') {
      return 0;
    }
    if (Array.isArray(event)) {
      return event.reduce((count, item) => count + this.handleMessage(item), 0);
    }

    const source = event.nodeId || event.brokerId || event.source;
    if (source && source === this.nodeId) {
      // Do not deliver our own published message a second time.
      return 0;
    }
    if (typeof event.topic !== 'string') {
      return 0;
    }

    const payload = decodePayload(event);
    const meta = {
      qos: SUPPORTED_QOS,
      retain: false,
      dup: false,
      source
    };

    if (this.localDeliver) {
      try {
        const delivered = this.localDeliver(event.topic, payload, meta);
        return typeof delivered === 'number' ? delivered : 1;
      } catch (error) {
        console.error('[BrokerPubSub] 本地投递失败:', error);
        return 0;
      }
    }
    return deliverToLocalSubscribers(event.topic, payload, meta);
  }

  handleChannelMessage(channel, message) {
    if (channel === BROKER_SUBSCRIPTION_CHANNEL) {
      return this.handleSubscriptionMessage(message);
    }
    if (channel === BROKER_MESSAGE_CHANNEL) {
      return this.handleMessage(message);
    }
    return channel === BROKER_MESSAGE_CHANNEL ? 0 : false;
  }

  getRemoteSubscriptions() {
    return this.remoteSubscriptions;
  }

  getRemoteBrokerIds() {
    return Array.from(this.remoteSubscriptions.keys());
  }

  getRemoteTopics(nodeId, clientId) {
    const brokerSubscriptions = this.remoteSubscriptions.get(nodeId);
    if (!brokerSubscriptions) {
      return [];
    }
    if (clientId === undefined) {
      const topics = [];
      for (const clientTopics of brokerSubscriptions.values()) {
        topics.push(...clientTopics);
      }
      return Array.from(new Set(topics));
    }
    return Array.from(brokerSubscriptions.get(clientId) || []);
  }

  getRemoteSubscribers(topic) {
    const subscribers = [];
    for (const [nodeId, brokerSubscriptions] of this.remoteSubscriptions.entries()) {
      for (const [clientId, topics] of brokerSubscriptions.entries()) {
        for (const filter of topics) {
          if (topicMatchesFilter(topic, filter)) {
            subscribers.push({ nodeId, clientId });
            break;
          }
        }
      }
    }
    return subscribers;
  }

  getRemoteBrokerIdsForTopic(topic) {
    return Array.from(new Set(this.getRemoteSubscribers(topic).map(({ nodeId }) => nodeId)));
  }

  clearRemoteSubscriptions() {
    this.remoteSubscriptions.clear();
  }
}

const brokerPubSub = new BrokerPubSub();

export {
  BrokerPubSub,
  brokerPubSub,
  BROKER_SUBSCRIPTION_CHANNEL,
  BROKER_MESSAGE_CHANNEL,
  deliverToLocalSubscribers,
  topicMatchesFilter
};
