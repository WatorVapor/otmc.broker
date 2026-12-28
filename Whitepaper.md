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

## Non-Goals

- **Not Large-Scale IoT** — OTMC is designed for small-scale, independently managed IoT environments. A typical deployment has about 10 devices per Space, with a recommended upper limit of 100 devices per Space.
- **Not a Centralized Identity Provider** — OTMC does not rely on a centralized identity provider or tenant registration. Each Space independently manages its own identities, certificates, and access policies.
- **Not a Centralized ACL Database** — OTMC does not rely on a centralized ACL database. Each Space's ACL is embedded in its certificate, and brokers enforce a single Space's policy without needing a centralized database.
- **No Ownership Transfer** — The current OTMC design does not support Space owner key recovery or ownership transfer. Ownership is controlled cryptographically.
- **Not Complex Identity Management** — OTMC aims to simplify identity and access management. Each Space is an independent trust, routing, and policy domain, avoiding complex centralized identity management.
- **Not Complex Message Routing** — OTMC message routing is based on Space identity and ACL, avoiding complex centralized routing policies. Messages within each Space are strictly isolated, ensuring security and privacy.
- **MQTT 5 Protocol** — OTMC uses the MQTT 5 protocol.
    - Supported: QoS 0
    - Not supported: QoS 1, QoS 2, will messages, properties, and other features

## Architecture

### Static Architecture

```mermaid
flowchart TB
    subgraph Spaces["MQTT Clients"]
        direction LR
        subgraph SP1["Client Space 1 \n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C1a["Client 1-A"] <-->|ACL-based communication| C1b["Client 1-B"]
        end
        subgraph SP2["Client Space 2\n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C2a["Client 2-A"] <-->|ACL-based communication| C2b["Client 2-B"]
        end
        subgraph SP3["Client Space 3\n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C3a["Client 3-A"] <-->|ACL-based communication| C3b["Client 3-B"]
        end
        subgraph SP4["Client Space 4\n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C4a["Client 4-A"] <-->|ACL-based communication| C4b["Client 4-B"]
        end
        subgraph SP5["Client Space 5\n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C5a["Client 5-A"] <-->|ACL-based communication| C5b["Client 5-B"]
        end
        subgraph SP6["Client Space 6\n One Space top certificate\nissues all client certificates\nSpace management and isolation by certificate chain"]
            direction TB
            C6a["Client 6-A"] <-->|ACL-based communication| C6b["Client 6-B"]
        end

        %% Spaces are isolated by ACL (horizontally adjacent, dashed)
        %%SP1 <-.->|ACL-based isolation| SP4
        %%SP2 <-.->|ACL-based isolation| SP3
        %%SP3 <-.->|ACL-based isolation| SP4
        %%SP4 <-.->|ACL-based isolation| SP5
        %%SP5 <-.->|ACL-based isolation| SP6


    end

    subgraph BrokerCluster["MQTT Broker Open + Permissionless Cluster"]
        direction LR
        B1["Broker Node 1"]
        B2["Broker Node 2"]
        B3["Broker Node 3"]
        B4["Broker Node 4"]
        B5["Broker Node 5"]
    end

    subgraph RedisCluster["Redis Cluster"]
        direction LR
        R1["Redis Node 1"]
        R2["Redis Node 2"]
        R3["Redis Node 3"]
    end

    SP1 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B1
    SP2 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B2
    SP3 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B3
    SP4 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B4
    SP5 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B5
    SP6 -->|mTLS,\n route to Broker by\nSpace certificate public key\nassign MQTT ACL| B5

    B1 --> |Broker node discovery\nlow-volume cross-Broker messaging|R1
    B2 --> |Broker node discovery\nlow-volume cross-Broker messaging|R2
    B3 --> |Broker node discovery\nlow-volume cross-Broker messaging|R3
    B4 --> |Broker node discovery\nlow-volume cross-Broker messaging|R1
    B5 --> |Broker node discovery\nlow-volume cross-Broker messaging|R2

    style Spaces fill:#FAFAFA,stroke:#888,stroke-width:2px,color:#333
    style BrokerCluster fill:#E8F4FD,stroke:#2A7,stroke-width:2px,color:#035
    style RedisCluster fill:#FDEDE8,stroke:#D63,stroke-width:2px,color:#830

    style SP1 fill:#FFE0E0,stroke:#D33,stroke-width:2px,color:#900
    style SP2 fill:#E0F0FF,stroke:#36C,stroke-width:2px,color:#036
    style SP3 fill:#E0FFE0,stroke:#3A3,stroke-width:2px,color:#060
    style SP4 fill:#FFF4D0,stroke:#C90,stroke-width:2px,color:#850
    style SP5 fill:#F0E0FF,stroke:#93C,stroke-width:2px,color:#509
    style SP6 fill:#E0FFFF,stroke:#099,stroke-width:2px,color:#066

    style C1a fill:#FFE0E0,stroke:#D33
    style C1b fill:#FFE0E0,stroke:#D33
    style C2a fill:#E0F0FF,stroke:#36C
    style C2b fill:#E0F0FF,stroke:#36C
    style C3a fill:#E0FFE0,stroke:#3A3
    style C3b fill:#E0FFE0,stroke:#3A3
    style C4a fill:#FFF4D0,stroke:#C90
    style C4b fill:#FFF4D0,stroke:#C90
    style C5a fill:#F0E0FF,stroke:#93C
    style C5b fill:#F0E0FF,stroke:#93C
    style C6a fill:#E0FFFF,stroke:#099
    style C6b fill:#E0FFFF,stroke:#099

    style B1 fill:#E8F4FD,stroke:#2A7
    style B2 fill:#E8F4FD,stroke:#2A7
    style B3 fill:#E8F4FD,stroke:#2A7
    style B4 fill:#E8F4FD,stroke:#2A7
    style B5 fill:#E8F4FD,stroke:#2A7
    style R1 fill:#FDEDE8,stroke:#D63
    style R2 fill:#FDEDE8,stroke:#D63
    style R3 fill:#FDEDE8,stroke:#D63
```

### Space Certificate Issuance (Use Case Diagram)

```mermaid
flowchart TB
    Owner["👤 Space Owner"]
    Device["🔌 Device"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker Node"]

    subgraph System["Space Certificate Issuance"]
        direction TB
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
- The same Space is routed to the same Broker node, reducing cross-node communication.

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
