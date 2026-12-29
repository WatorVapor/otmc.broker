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

class ClientTopic {
  constructor() {
    this.subscriptions = new Map();
  }

  addSubscription(topic, clientId) {
    console.log('ClientTopic:addSubscription:topic=<', topic, '>');
    console.log('ClientTopic:addSubscription:clientId=<', clientId, '>');
    if (this.subscriptions.has(topic)) {
      this.subscriptions.get(topic).add(clientId);
      return;
    }
    this.subscriptions.set(topic, new Set([clientId]));
  }

  removeSubscription(topic, clientId) {
    console.log('ClientTopic:removeSubscription:topic=<', topic, '>');
    console.log('ClientTopic:removeSubscription:clientId=<', clientId, '>');
    const clients = this.subscriptions.get(topic);
    if (!clients) {
      return false;
    }
    const removed = clients.delete(clientId);
    if (clients.size === 0) {
      this.subscriptions.delete(topic);
    }
    return removed;
  }

  getSubscriptions(topic) {
    console.log('ClientTopic:getSubscriptions:topic=<', topic, '>');
    console.log('ClientTopic:getSubscriptions:subscriptions=<', this.subscriptions, '>');
    return this.mathPatternSubscriptions(topic);
  }

  removeClient(clientId) {
    const removedTopics = [];
    for (const [topic, clients] of this.subscriptions.entries()) {
      if (clients.delete(clientId)) {
        removedTopics.push(topic);
      }
      if (clients.size === 0) {
        this.subscriptions.delete(topic);
      }
    }
    return removedTopics;
  }

  clear() {
    this.subscriptions.clear();
  }

  mathPatternSubscriptions(topic) {
    console.log('ClientTopic:mathPatternSubscriptions:topic=<', topic, '>');
    const matchedClients = new Set();
    for (const [subscribedTopic, clients] of this.subscriptions.entries()) {
      console.log('ClientTopic:mathPatternSubscriptions:subscribedTopic=<', subscribedTopic, '>');
      if (!topicMatchesFilter(topic, subscribedTopic)) {
        continue;
      }
      for (const clientId of clients) {
        matchedClients.add(clientId);
      }
    }
    const result = Array.from(matchedClients);
    console.log('ClientTopic:mathPatternSubscriptions:result=<', result, '>');
    return result;
  }
}

export { ClientTopic, topicMatchesFilter };
