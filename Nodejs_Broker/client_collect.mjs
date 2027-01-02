class ClientCollector {
  constructor() {
    this.clients = new Map();
    this.pendingChallenges = new Map();
    this.access = new Map();
  }
  addClient(clientId, client) {
    this.clients.set(clientId, client);
  }

  removeClient(clientId) {
    this.clients.delete(clientId);
    this.pendingChallenges.delete(clientId);
    this.access.delete(clientId);
  }

  getClient(clientId) {
    console.log('ClientCollector:getClient:clientId=<', clientId, '>');
    return this.clients.get(clientId);
  }

  getAllClients() {
    return Array.from(this.clients.values());
  }

  addChallenge(clientId, challenge) {
    this.pendingChallenges.set(clientId, challenge);
  }

  getChallenge(clientId) {
    return this.pendingChallenges.get(clientId);
  }

  removeChallenge(clientId) {
    this.pendingChallenges.delete(clientId);
  }

  consumeChallenge(clientId, challenge) {
    const pendingChallenge = this.pendingChallenges.get(clientId);
    if (!pendingChallenge || pendingChallenge !== challenge) {
      return false;
    }
    this.pendingChallenges.delete(clientId);
    return true;
  }

  getAllChallenges() {
    return Array.from(this.pendingChallenges.entries());
  }

  setAccess(clientId, access) {
    this.access.set(clientId, access);
  }

  getAccess(clientId) {
    return this.access.get(clientId);
  }

  removeAccess(clientId) {
    this.access.delete(clientId);
  }

  clear() {
    this.clients.clear();
    this.pendingChallenges.clear();
    this.access.clear();
  }

  hasClient(clientId) {
    return this.clients.has(clientId);
  }

  hasChallenge(clientId, challenge) {
    console.log('ClientCollector:hasChallenge:pendingChallenges=<', this.pendingChallenges, '>');
    console.log('ClientCollector:hasChallenge:clientId=<', clientId, '>, challenge=<', challenge, '>');
    const pendingChallenge = this.pendingChallenges.get(clientId);
    console.log('ClientCollector:hasChallenge:pendingChallenge=<', pendingChallenge, '>');
    return pendingChallenge && pendingChallenge === challenge;
  }

  getClientCount() {
    return this.clients.size;
  }
}

export { ClientCollector };
