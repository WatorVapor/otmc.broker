# OTMC Broker

**Open, Permissionless MQTT Network**

OTMC (Open Trustless MQTT Cluster) is an open, distributed MQTT messaging infrastructure designed for small-scale IoT environments.

It enables anyone to create and operate their own MQTT Space without centralized registration or permission. Each Space maintains independent cryptographic ownership, identity management, routing, and access control, while participating in a shared distributed MQTT network.

## Key Features

- **Permissionless Space Creation** — Anyone can create an MQTT Space without centralized account registration or administrator approval.
- **Space Independence** — Each Space is an isolated trust, routing, and policy domain with its own certificate authority, device identities, ACL, and message namespace.
- **Self-Sovereign Ownership** — Each Space has its own cryptographic owner identity. Ownership and management are controlled by the Space Owner.
- **Independent PKI** — Each Space maintains its own certificate authority and device identity hierarchy.
- **Identity-Based Security** — Device authentication and MQTT access control are based on cryptographic identities and certificates.
- **Space-Based Routing** — Messages are routed according to the Space identified from the authenticated client certificate chain. Messages belonging to one Space are never delivered to another Space.
- **Space-Based ACL** — Access control is defined per Space and enforced by the broker for both publishing and subscribing.
- **Certificate-Embedded ACL** — The Space ACL is stored in a custom X.509 extension field (OID `1.3.6.1.4.1.99999.1.1`, UTF-8 JSON) inside the Space certificate. The ACL is signed together with the Space identity, so it cannot be modified without invalidating the certificate chain.
- **Distributed MQTT Cluster** — Designed for message routing and communication across multiple Broker nodes, using Space-scoped channels between nodes.
- **Open Participation** — Independent developers and IoT projects can participate in the network.

## Architecture

### Static Architecture (Flowchart)

```mermaid
flowchart LR
    Space["Space<br/>Owner Key · CA · Embedded ACL"] -->|issues certificate| Device["Device"]
    Device -->|"MQTT 5 mTLS"| Broker["Broker Node"]
    Broker -->|"verify chain · enforce ACL"| Space
    Broker <-->|"Space-scoped messages"| Valkey[("Valkey Cluster")]
```

### Space Certificate Issuance (Use Case Diagram)

```mermaid
flowchart LR
    Owner(["Space Owner"])
    Device(["Device"])
    Service["SpaceService"]
    Broker["Broker Node"]

    subgraph System["Space Certificate Issuance"]
        Create(["Create Space<br/>define ACL"])
        Issue(["Issue Space certificate<br/>with embedded ACL"])
        Provision(["Provision certificate<br/>to Device"])
        Connect(["Verify chain<br/>and enforce ACL"])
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
    G->>G: Identify Space A from certificate chain
    G->>BA: Route connection by Space A
    BA->>BA: Authenticate device and load Space ACL
    DA->>BA: PUBLISH space-a/room/topic
    BA->>BA: Enforce Space A ACL on PUBLISH
    BA->>V: Publish on Space A scoped channel
    V-->>BB: Deliver to same Space only
    BB->>BB: Enforce Space A ACL on subscribers
    BB-->>DB: MQTT PUBLISH within Space A
    Note over BA,BB: No message leaves its Space boundary
```

Each Space is an independent trust, routing, and policy domain. Its certificate hierarchy, ACL, and message namespace are isolated from every other Space. Space Owners manage their own identities, certificates, and access policies without relying on a centralized identity provider.

## Space Design Philosophy

OTMC focuses on small-scale, independently managed IoT environments.

- Typical deployment: approximately 10 devices per Space.
- Recommended maximum: 100 devices per Space.
- Independent ownership and PKI management.
- Independent Space-scoped ACL and message routing.
- No centralized account or tenant registration.
- Simple identity and access management.

Each Space certificate carries its Space ACL in a custom X.509 extension field. The ACL is therefore bound to the Space identity and travels with the certificate chain; brokers enforce one Space's policy without needing a centralized ACL database.

Space ownership is cryptographically controlled. Owner key recovery and ownership transfer are intentionally not supported in the current design.

## Technology Stack

- **Runtime:** Node.js
- **Messaging:** MQTT 5
- **Distributed Messaging:** Valkey / Redis Pub/Sub
- **Routing:** Space-based message routing
- **Access Control:** Space-based ACL embedded in a Space certificate custom extension
- **Security:** TLS / mTLS / PKI / X.509
- **Identity:** Space-based cryptographic identities
- **Dashboard:** Vue.js / Vite

## Project Vision

OTMC aims to make secure IoT messaging infrastructure open and accessible.

Instead of relying on a centralized platform to manage every device and tenant, OTMC allows independent Spaces to establish their own identities, ACLs, and trust relationships within a shared messaging network while keeping each Space isolated.

**Create your Space. Own your identity. Connect your devices.**

## Project

GitHub: https://github.com/WatorVapor/otmc.broker
