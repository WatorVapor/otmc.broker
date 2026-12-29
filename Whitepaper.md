# OTMC Broker Whitepaper

**Open, Permissionless MQTT Network**

OTMC (Open Trustless MQTT Cluster) is an open, distributed MQTT messaging infrastructure designed for small-scale IoT environments.

It enables anyone to create and operate their own MQTT Space without centralized registration or permission. Each Space maintains independent cryptographic ownership, identity management, routing, and access control, while participating in a shared distributed MQTT network.

In OTMC, each Space uses a **Top / Intermediate / Leaf three-tier identity and permission space**. All three tiers are derived from the **Base58 encoding of the SPKI SHA-256 fingerprint** of the mTLS client certificate public key, and map directly to MQTT Topic paths. The Broker confirms which tier a node belongs to through private-key signature challenges, then grants publish permissions according to tier. When a Leaf node does not hold the Intermediate private key, an Intermediate node can issue a **delegation token bound to the Leaf identity, limited in scope, and short-lived**. The Leaf submits the token via MQTT 5 enhanced authentication (`AUTH`, reason code `0x19`), temporarily elevating its publish permissions without disconnecting. Subscription permissions default to `{Top}/#` as the base permission within a Space. Space Owners can also customize them and write the publish/subscribe ACL rules into a custom extension field of the Space certificate; the Broker enforces the certificate-embedded ACL on `SUBSCRIBE`.

---

## Key Features

- **Permissionless Space Creation** — Anyone can create an MQTT Space without centralized account registration or administrator approval.
- **Space Independence** — Each Space is an isolated trust, routing, and policy domain with its own certificate authority, device identities, ACL, and message namespace.
- **Self-Sovereign Ownership** — Each Space has its own cryptographic owner identity. Ownership and management are controlled by the Space Owner.
- **Independent PKI** — Each Space maintains its own certificate authority and device identity hierarchy.
- **Three-Tier Identity and Permission Space** — Each Space contains Top, Intermediate, and Leaf tiers; all three are derived from certificate public-key fingerprints and mapped to Topic paths `{Top}/{Intermediate}/{Leaf}/...`.
- **Public-Key Fingerprint Topic Namespace** — Tier IDs are `Base58(SHA-256(SPKI_DER))`. Base58 avoids conflicts with the MQTT Topic separator `/` and wildcards `#` and `+`.
- **Private-Key Signature Challenge** — A node proves membership in a tier by completing a Broker-issued signature challenge with the corresponding tier's private key.
- **Tiered Publish Permissions** — Passing the Leaf private-key challenge grants `{Top}/{Intermediate}/{Leaf}/#` publish permission; passing the Intermediate private-key challenge grants `{Top}/{Intermediate}/#`; passing the Top private-key challenge grants `{Top}/#`.
- **Base Subscription Permission and Custom Subscription ACL** — Clients in a Space have a default base subscription permission of `{Top}/#`; Space Owners can customize subscription rules and write them into a custom extension field of the Space certificate, and the Broker validates them against the certificate-embedded ACL on `SUBSCRIBE`.
- **Delegated Signature Authorization** — A Leaf without the Intermediate private key can request a delegation token from an Intermediate node. The token binds the Leaf identity, Topic scope, nonce, and expiry.
- **MQTT 5 Enhanced Authentication and Re-authentication** — Supports submitting new credentials or a delegation token via `AUTH` packets (reason code `0x19 Re-authenticate`) during an existing connection, letting the Broker refresh the connection's publish ACL without disconnecting.
- **Identity-Based Security** — Device authentication and MQTT access control are based on cryptographic identities and certificates.
- **Space-Based Routing** — Messages are routed according to the Space identified from the authenticated client certificate chain. Messages belonging to one Space are never delivered to another Space.
- **Space-Based ACL** — Access control is defined per Space and enforced by the broker for both publishing and subscribing; publish permissions are determined by tier challenges, while subscription permissions default to `{Top}/#` and can be customized via the Space certificate's embedded ACL.
- **Certificate-Embedded ACL** — The Space's publish and subscribe ACL is stored in a custom X.509 extension field (OID `1.3.6.1.4.1.99999.1.1`, UTF-8 JSON) inside the Space certificate. The ACL is signed together with the Space identity, is stored and distributed with the Space certificate file, and cannot be modified without invalidating the certificate chain.
- **Distributed MQTT Cluster** — Designed for message routing and communication across multiple Broker nodes, using Space-scoped channels between nodes.
- **Open Participation** — Independent developers and IoT projects can participate in the network.

---

## Non-Goals

- **Not Large-Scale IoT** — OTMC is designed for small-scale, independently managed IoT environments. A typical deployment has about 10 devices per Space, with a recommended upper limit of 100 devices per Space.
- **Not a Centralized Identity Provider** — OTMC does not rely on a centralized identity provider or tenant registration. Each Space independently manages its own identities, certificates, and access policies.
- **Not a Centralized ACL Database** — OTMC does not rely on a centralized ACL database. Each Space's ACL is embedded in its certificate, and brokers enforce a single Space's policy without needing a centralized database.
- **No Ownership Transfer** — The current OTMC design does not support Space owner key recovery or ownership transfer. Ownership is controlled cryptographically.
- **Not Complex Identity Management** — OTMC aims to simplify identity and access management. Each Space is an independent trust, routing, and policy domain, avoiding complex centralized identity management.
- **Not Complex Message Routing** — OTMC message routing is based on Space identity and ACL, avoiding complex centralized routing policies. Messages within each Space are strictly isolated, ensuring security and privacy.
- **MQTT 5 Protocol** — OTMC uses the MQTT 5 protocol.
  - Supported: QoS 0
  - Supported: MQTT 5 enhanced authentication (`AUTH` packets) for signature challenges and permission refresh
  - Not supported: QoS 1, QoS 2, will messages, and other features

---

## Architecture

### Static Architecture

```mermaid
flowchart TB
    subgraph Spaces["MQTT Clients"]
        direction LR
        subgraph SP1["Space 1\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C1a["Client 1-A"] <-->|ACL-based communication| C1b["Client 1-B"]
        end
        subgraph SP2["Space 2\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C2a["Client 2-A"] <-->|ACL-based communication| C2b["Client 2-B"]
        end
        subgraph SP3["Space 3\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C3a["Client 3-A"] <-->|ACL-based communication| C3b["Client 3-B"]
        end
        subgraph SP4["Space 4\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C4a["Client 4-A"] <-->|ACL-based communication| C4b["Client 4-B"]
        end
        subgraph SP5["Space 5\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C5a["Client 5-A"] <-->|ACL-based communication| C5b["Client 5-B"]
        end
        subgraph SP6["Space 6\nTop / Intermediate / Leaf three tiers\nSpace management and isolation by certificate chain"]
            direction TB
            C6a["Client 6-A"] <-->|ACL-based communication| C6b["Client 6-B"]
        end
    end

    subgraph BrokerCluster["MQTT Broker Open + Permissionless Cluster"]
        direction LR
        B1["Broker Node 1"]
        B2["Broker Node 2"]
        B3["Broker Node 3"]
        B4["Broker Node 4"]
        B5["Broker Node 5"]
    end

    subgraph RedisCluster["Valkey / Redis Cluster"]
        direction LR
        R1["Valkey Node 1"]
        R2["Valkey Node 2"]
        R3["Valkey Node 3"]
    end

    SP1 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B1
    SP2 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B2
    SP3 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B3
    SP4 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B4
    SP5 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B5
    SP6 -->|mTLS,\nroute to Broker by\nSpace certificate public key\nassign MQTT ACL| B5

    B1 --> |Broker node discovery\nlow-volume cross-Broker messaging|R1
    B2 --> |Broker node discovery\nlow-volume cross-Broker messaging|R2
    B3 --> |Broker node discovery\nlow-volume cross-Broker messaging|R3
    B4 --> |Broker node discovery\nlow-volume cross-Broker messaging|R1
    B5 --> |Broker node discovery\nlow-volume cross-Broker messaging|R2

    style Spaces fill:#FAFAFA,stroke:#888,stroke-width:2px,color:#333
    style BrokerCluster fill:#E8F4FD,stroke:#2A7,stroke-width:2px,color:#035
    style RedisCluster fill:#FDEDE8,stroke:#D63,stroke-width:2px,color:#830
```

### Three-Tier Identity and Permission Space

Each Space uses a three-tier identity structure:

```text
Space (Top)
  │
  ├── Intermediate
  │     ├── Leaf
  │     ├── Leaf
  │     └── ...
  │
  └── Intermediate
        └── Leaf
```

The three tier IDs are derived from certificate public-key fingerprints:

```text
T = Base58( SHA-256( SPKI_DER(top public key) ) )
I = Base58( SHA-256( SPKI_DER(intermediate public key) ) )
L = Base58( SHA-256( SPKI_DER(leaf public key) ) )
```

- Using the **SPKI DER public key** rather than the whole certificate for hashing prevents certificate renewal from changing the Topic hierarchy.
- Use the Bitcoin Base58 alphabet: `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`, which excludes `0 O I l + / =` and does not conflict with the MQTT Topic separator `/` or wildcards `#` and `+`.
- MQTT Topics are case-sensitive; neither the Broker nor clients may normalize the case of Base58 IDs.
- Keeping at least 160 bits (20 bytes) of fingerprint is recommended; if truncation is used, the entire network must apply the same truncation rule.

Topic paths are tier identity paths:

```text
{T}/{I}/{L}/telemetry
{T}/{I}/{L}/cmd
{T}/{I}/line1/status
{T}/global/announcement
```

Permission tree:

```text
{T}/#                       ← Passing Top private-key challenge
└── {T}/{I}/#               ← Passing Intermediate private-key challenge
    └── {T}/{I}/{L}/#       ← Passing Leaf private-key challenge
```

> Note: `#` appears only in ACL match patterns; actual PUBLISH Topics cannot contain `#`.

Publish permissions are determined by the tier proven by the private-key signature challenge, while subscription permissions default to the Space-level base permission `{T}/#`. Space Owners can write a custom ACL into the Space certificate's custom extension field to narrow or adjust the subscription scope (for example, narrowing it to `{T}/{I}/#` or `{T}/{I}/{L}/#`); the Broker enforces the certificate-embedded ACL.

### Hierarchy Binding and Trust

A public-key fingerprint only proves "I am this public key"; it **does not prove** that `I` belongs to `T` or that `L` belongs to `I`. Hierarchy binding must be proven by one of the following:

- Space certificate chain: the Top certificate issues the Intermediate certificate, and the Intermediate certificate issues the Leaf certificate;
- Space registry: the Broker maintains `T → I → L` authorization records;
- Parent private-key signature: the Top signs the public-key fingerprint of `I`, and the Intermediate signs the public-key fingerprint of `L`.

During authentication, the Broker must verify all of the following:

1. The Base58 value of the current mTLS certificate public-key fingerprint equals the corresponding tier ID in the Topic;
2. That tier ID indeed belongs to its parent tier;
3. The certificate chain or registry record has not been tampered with.

### Space Certificate Issuance (Use Case Diagram)

```mermaid
flowchart TB
    Owner["👤 Space Owner"]
    Device["🔌 Device"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker Node"]

    subgraph System["Space Certificate Issuance"]
        direction TB
        Create(["Create Space<br/>define publish and subscribe ACL"])
        Issue(["Issue Space certificate<br/>with embedded ACL<br/>default subscription {T}/#"])
        Provision(["Provision certificate<br/>to Device"])
        Connect(["Verify chain<br/>load certificate-embedded ACL<br/>and enforce ACL"])
    end

    Owner --> Create
    Create -.->|include| Issue
    Service -.->|support| Issue
    Issue -.->|include| Provision
    Owner --> Provision
    Provision -.->|include| Connect
    Device --> Connect
    Broker -.->|support| Connect
```

### Signature Challenge and Permission Elevation (UML Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    participant D as Leaf Device
    participant B as Broker
    participant V as Valkey Cluster

    D->>B: mTLS CONNECT (certificate public-key fingerprint = L)
    B->>B: Identify Space T and tier L from certificate chain
    B-->>D: AUTH challenge (nonce, method)
    D->>B: AUTH response (leaf private-key signature)
    B->>B: Verify signature, confirming possession of leaf private key
    B-->>D: CONNACK Success<br/>PUB ACL = {T}/{I}/{L}/#<br/>SUB ACL = certificate-embedded ACL / default {T}/#
    D->>B: PUBLISH {T}/{I}/{L}/telemetry
    B->>B: Validate against Leaf publish ACL
    D->>B: SUBSCRIBE {T}/{I}/telemetry
    B->>B: Validate against certificate-embedded subscription ACL
    B->>V: Publish to Space T isolated channel
    V-->>B: Deliver to subscribers in the same Space
```

### Intermediate Private-Key Challenge to Elevate Permissions

```mermaid
sequenceDiagram
    autonumber
    participant I as Intermediate Node
    participant B as Broker

    I->>B: mTLS CONNECT (certificate public-key fingerprint = I)
    B-->>I: AUTH challenge (nonce, method)
    I->>B: AUTH response (intermediate private-key signature)
    B->>B: Verify signature, confirming I belongs to T
    B-->>I: CONNACK Success<br/>PUB ACL = {T}/{I}/#<br/>SUB ACL = certificate-embedded ACL / default {T}/#
    I->>B: PUBLISH {T}/{I}/line1/status
    B->>B: Intermediate ACL validation passes
```

### Leaf Delegated Signature: Temporary Permission Elevation Without the Intermediate Private Key

```mermaid
sequenceDiagram
    autonumber
    participant L as Leaf Node
    participant I as Intermediate Node
    participant B as Broker

    L->>I: Request delegated signature<br/>subject=L, scope={T}/{I}/#, nonce=N1, exp=T1
    I->>I: Sign delegation token with intermediate private key
    I-->>L: delegation token
    L->>B: AUTH (Reason=0x19 Re-authenticate)<br/>with delegation token
    B->>B: Verify:<br/>- H(pubI)==I and I belongs to T<br/>- H(pubLeaf)==L and L belongs to I<br/>- intermediate signature is valid<br/>- scope does not exceed authorization<br/>- nonce/exp are valid
    B-->>L: AUTH Success
    B->>B: Temporarily refresh PUB ACL for this connection<br/>= {T}/{I}/# (with expiry)
    L->>B: PUBLISH {T}/{I}/line1/status
    B->>B: Temporary ACL validation passes
```

Suggested delegation token structure:

```text
delegation = Sign_intermediate(
  version        = "otmc-acl-delegation/v1",
  audience       = broker_id,
  top            = T,
  intermediate   = I,
  subjectLeaf    = L,
  clientId       = <current MQTT client_id>,
  scope          = "{T}/{I}/#",   // or narrower: {T}/{I}/{L}/#
  nonce          = <Broker challenge nonce>,
  issuedAt       = <timestamp>,
  expiresAt      = <short validity period>,
  purpose        = "publish_delegation"
)
```

Security constraints:

- The delegation token must be bound to the current Leaf's `clientId` and public-key fingerprint `L` to prevent impersonation by other nodes.
- `scope` must not exceed `{T}/{I}/#`; an Intermediate cannot use delegation to grant away Top permissions.
- Delegation chains should allow only one hop: Intermediate delegates to Leaf; Leaf cannot re-delegate.
- Delegation tokens should have a short validity period to make revocation easier.
- The Broker must verify that the Intermediate is allowed to delegate to that Leaf (this can be declared via a delegation policy field in the Space ACL).

### Message Routing and ACL Enforcement (UML Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    participant DA as Device in Space A
    participant G as mTLS Gateway
    participant BA as Broker Node A
    participant V as Valkey Cluster
    participant BB as Broker Node B
    participant DB as Device in Space A

    DA->>G: MQTT CONNECT over mTLS
    G->>G: Identify Space A and tier from certificate chain
    G->>BA: Route connection by Space A
    BA->>BA: Authenticate device and load Space certificate-embedded ACL
    DA->>BA: PUBLISH {T}/{I}/{L}/topic
    BA->>BA: Validate PUBLISH against tier publish ACL
    BA->>V: Publish on Space A isolated channel
    V-->>BB: Deliver to same Space only
    BB->>BB: Validate SUBSCRIBE against Space certificate-embedded subscription ACL
    BB-->>DB: MQTT PUBLISH within Space A
    Note over BA,BB: No message leaves its Space boundary
```

Each Space is an independent trust, routing, and policy domain. Its certificate hierarchy, ACL, and message namespace are isolated from every other Space. Space Owners manage their own identities, certificates, and access policies without relying on a centralized identity provider.

---

## Identity and Permission Model

### Three-Tier Publish Permissions

| Proof Method | Publish ACL Pattern | Description |
|---|---|---|
| Leaf private-key signature challenge passed | `{T}/{I}/{L}/#` | Can publish only within its own Leaf scope |
| Intermediate private-key signature challenge passed | `{T}/{I}/#` | Can publish across the entire Intermediate scope |
| Top private-key signature challenge passed | `{T}/#` | Can publish across the entire Space |
| Leaf + Intermediate delegation token | `{T}/{I}/#` or narrower | Temporary elevation with expiry |

### Subscription Permissions and Certificate-Embedded ACL

OTMC models publish permissions and subscription permissions separately:

- **Publish permissions** are determined per tier by private-key signature challenges: Leaf / Intermediate / Top receive `{T}/{I}/{L}/#`, `{T}/{I}/#`, and `{T}/#` respectively.
- **Base subscription permission** is granted by default to clients in the Space as `{T}/#`, allowing them to subscribe to any Topic within the Space namespace without crossing Space boundaries.
- **Custom subscription permissions** are defined by the Space Owner: when creating the Space and issuing the Space certificate, publish/subscribe ACLs are written into the Space certificate's custom X.509 extension field (OID `1.3.6.1.4.1.99999.1.1`, UTF-8 JSON). The ACL is signed with the certificate and stored in the Space certificate file, and cannot be tampered with without breaking the certificate chain.
- The Broker reads this extension from the client-submitted certificate chain during authentication and loads the ACL. `SUBSCRIBE` must match the certificate-embedded subscription rules, otherwise the Broker returns `SUBACK 0x87 Not authorized`. Custom rules may only exist within the `{T}` namespace and cannot extend permissions to other Spaces.

Certificate-embedded ACL example (placeholders `{T}` / `{I}` / `{L}` are filled in by the Broker from certificate-chain public-key fingerprints; when no `sub` rules are declared, `{T}/#` is used by default):

```json
{
  "version": 1,
  "type": "ceiling",
  "namespace": "{T}",
  "pub": ["{T}/{I}/{L}/#"],
  "sub": ["{T}/#"]
}
```

The Space Owner can change `sub` to a narrower pattern (for example `["{T}/{I}/#"]` or `["{T}/{I}/{L}/#"]`) to restrict subscription scope. Modifying the ACL requires reissuing the Space certificate with the new extension field; the new certificate ACL takes effect after the client reconnects or re-authenticates.

### Permission Refresh Flow

1. **Initial connection**: The mTLS handshake proves possession of the certificate private key; the Broker computes `T/I/L` from the certificate chain, matches the Topic path, and reads the ACL from the Space certificate's custom extension field; MQTT 5 enhanced authentication can add a signature challenge confirming that the node actually holds the corresponding tier private key; after `CONNACK`, publish permissions and subscription permissions are granted (subscriptions default to `{T}/#`, or use the custom subscription ACL embedded in the certificate).
2. **Permission elevation**: After receiving a delegation token issued by an Intermediate, the Leaf proactively sends an `AUTH` packet (reason code `0x19 Re-authenticate`) carrying the token; once the Broker verifies it, it refreshes the temporary publish ACL for that connection.
3. **Permission revocation**: The temporary ACL becomes invalid when the delegation token expires, the connection closes, or another `AUTH` refresh lowers permissions.

### Mapping to MQTT 5 Enhanced Authentication

| MQTT 5 Element | Use in OTMC |
|---|---|
| `Authentication Method` in `CONNECT` | Declares the challenge method used by the Space |
| `AUTH` reason code `0x18 Continue authentication` | Continues the challenge-response exchange |
| `AUTH` reason code `0x19 Re-authenticate` | Client-initiated re-authentication submitting a new challenge response or delegation token |
| `CONNACK` / `AUTH` Success | Broker refreshes the connection's publish ACL and the subscription ACL governed by the certificate-embedded ACL |

Constraints:

- Re-authentication must use the same `Authentication Method` as the initial `CONNECT`.
- Re-authentication is initiated by the client; the Broker cannot proactively require the client to re-authenticate.
- On re-authentication failure, the Broker should send a `DISCONNECT` with an error code and close the connection.
- After successful re-authentication, the ACL is refreshed according to the new credentials and the current certificate chain; therefore the delegation token must explicitly carry the target `scope` so permissions are not accidentally cleared or expanded.

---

## Space Design Philosophy

OTMC focuses on small-scale, independently managed IoT environments.

- Typical deployment: approximately 10 devices per Space.
- Recommended maximum: 100 devices per Space.
- Independent ownership and PKI management.
- Independent Space-scoped ACL and message routing.
- No centralized account or tenant registration.
- Simple identity and access management.
- The same Space is routed to the same Broker node, reducing cross-node communication.
- Each Space uses Top / Intermediate / Leaf three-tier identities, with Topic paths equal to public-key fingerprint paths.
- Tier permissions are obtained through private-key signature challenges; a Leaf missing the Intermediate private key can temporarily elevate permissions through a delegation token.

Each Space certificate carries its Space ACL (including publish and subscribe rules) in a custom X.509 extension field. When no custom subscription rules are written, the subscription permission defaults to the base permission `{T}/#`; the Space Owner can customize the subscription ACL in the certificate. The ACL is therefore bound to the Space identity and travels with the certificate chain; brokers enforce one Space's policy without needing a centralized ACL database.

Space ownership is cryptographically controlled. Owner key recovery and ownership transfer are intentionally not supported in the current design.

---

## Technology Stack

- **Runtime:** Node.js
- **Messaging Protocol:** MQTT 5
- **Distributed Messaging:** Valkey / Redis Pub/Sub
- **Routing:** Space-based message routing
- **Access Control:** Space and three-tier identity-based publish/subscribe ACL embedded in a Space certificate custom extension; default base subscription permission `{T}/#`, customizable in the certificate
- **Identity Identifier:** `Base58(SHA-256(SPKI_DER))` public-key fingerprint
- **Permission Elevation:** Private-key signature challenge + Intermediate delegated signature + MQTT 5 `AUTH` re-authentication
- **Security:** TLS / mTLS / PKI / X.509
- **Identity:** Space-based cryptographic identities
- **Dashboard:** Vue.js / Vite

---

## Project Vision

OTMC aims to make secure IoT messaging infrastructure open and accessible.

Instead of relying on a centralized platform to manage every device and tenant, OTMC allows independent Spaces to establish their own identities, ACLs, and trust relationships within a shared messaging network while keeping each Space isolated.

**Create your Space. Own your identity. Connect your devices.**

---

## Project

GitHub: https://github.com/WatorVapor/otmc.broker

---

## Appendix: Glossary

| Term | Meaning |
|---|---|
| Space | An independent trust, routing, and policy domain, corresponding to the Top tier |
| Top | Space top-level identity, publish scope `{T}/#` |
| Intermediate | Intermediate-tier identity, publish scope `{T}/{I}/#` |
| Leaf | Leaf device identity, publish scope `{T}/{I}/{L}/#` |
| T / I / L | Base58 public-key fingerprint IDs of Top / Intermediate / Leaf |
| Signature challenge | Broker sends a nonce; the node signs it with the corresponding tier's private key to prove possession |
| Delegation token | Short-lived authorization credential signed by an Intermediate's private key, binding a Leaf and scope |
| Re-authentication | Client-initiated permission refresh via `AUTH(0x19)` |
| Subscription ACL | Controls the range of subscribable Topics; default base permission is `{T}/#`, customizable via the Space certificate's embedded ACL |
| Certificate-embedded ACL | Publish/subscribe rules stored in a Space certificate's custom extension field (OID `1.3.6.1.4.1.99999.1.1`, UTF-8 JSON) |
