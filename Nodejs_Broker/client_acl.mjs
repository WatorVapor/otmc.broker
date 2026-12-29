class ClientAcl {
  constructor() {
    this.acls = new Map();
  }
  addAcl(clientId, acl) {
    this.acls.set(clientId, acl);
  }

  removeAcl(clientId) {
    this.acls.delete(clientId);
  }

  getAcl(clientId) {
    return this.acls.get(clientId);
  }

  getAllAcls() {
    return Array.from(this.acls.values());
  }

  clear() {
    this.acls.clear();
  }
}

export { ClientAcl };
