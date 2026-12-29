import { ClientCollector } from './client_collect.mjs';
import { ClientTopic } from './client_topics.mjs';
import { ClientAcl } from './client_acl.mjs';

class BrokerState {
  constructor({
    collect = new ClientCollector(),
    topics = new ClientTopic(),
    acl = new ClientAcl(),
  } = {}) {
    this.collect = collect;
    this.topics = topics;
    this.acl = acl;
  }

  clear() {
    this.collect.clear();
    this.topics.clear();
    this.acl.clear();
  }
}

const defaultBrokerState = new BrokerState();

export { BrokerState, defaultBrokerState };
