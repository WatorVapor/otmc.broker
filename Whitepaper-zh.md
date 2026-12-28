# OTMC Broker

**开放、无需许可的 MQTT 网络**

OTMC（Open Trustless MQTT Cluster，开放去信任 MQTT 集群）是一套面向小规模物联网环境的开放、分布式 MQTT 消息基础设施。

它使任何人都能够创建并运营自己的 MQTT Space，而无需中心化注册或授权。每个 Space 维护独立的加密所有权、身份管理、消息路由与访问控制，同时共同参与一个共享的分布式 MQTT 网络。

## 核心特性

- **无需许可的 Space 创建** — 任何人都可以创建 MQTT Space，无需中心化账号注册或管理员审批。
- **Space 独立性** — 每个 Space 都是独立的信任域、路由域和策略域，拥有各自的证书颁发机构、设备身份、ACL 和消息命名空间。
- **自主主权所有权** — 每个 Space 都拥有自己的加密所有者身份。所有权与管理由 Space 所有者控制。
- **独立 PKI** — 每个 Space 维护自己的证书颁发机构和设备身份层级。
- **基于身份的安全机制** — 设备认证与 MQTT 访问控制基于加密身份和证书。
- **基于 Space 的路由** — 消息根据已认证客户端证书链所标识的 Space 进行路由。属于某个 Space 的消息绝不会投递到其他 Space。
- **基于 Space 的 ACL** — 访问控制按 Space 定义，并由 Broker 对发布和订阅进行强制校验。
- **证书内嵌 ACL** — Space ACL 保存在 Space 证书的自定义 X.509 扩展字段（OID `1.3.6.1.4.1.99999.1.1`，UTF-8 JSON）中。ACL 与 Space 身份一同被签名，任何篡改都会使证书链失效。
- **分布式 MQTT 集群** — 面向多个 Broker 节点之间的消息路由与通信，节点间使用按 Space 隔离的通道。
- **开放参与** — 独立开发者和物联网项目都可以加入网络。

## 非目标声明
- **非大规模物联网** — OTMC 设计用于小规模、独立管理的物联网环境。每个 Space 典型部署约 10 台设备，建议上限为 100 台设备。
- **非中心化身份提供者** — OTMC 不依赖中心化身份提供者或租户注册。每个 Space 都独立管理自己的身份、证书和访问策略。
- **非中心化 ACL 数据库** — OTMC 不依赖中心化 ACL 数据库。每个 Space 的 ACL 都内嵌在其证书中，Broker 无需中心化数据库即可执行单个 Space 的策略。
- **非所有权转移** — OTMC 当前设计不支持 Space 所有者密钥恢复或所有权转移。所有权由密码学方式控制。
- **非复杂身份管理** — OTMC 旨在简化身份与访问管理。每个 Space 都是独立的信任域、路由域和策略域，避免了复杂的中心化身份管理。
- **非复杂消息路由** — OTMC 的消息路由基于 Space 的身份和 ACL，避免了复杂的中心化路由策略。每个 Space 的消息都严格隔离，确保安全性和隐私性。
- **MQTT 5 协议**  OTMC 使用 MQTT 5 协议。
    - 支持 
        QoS0 
    - 非支持
        QoS1、QoS2、遗嘱消息、属性等特性，确保可靠的消息传递和灵活的通信模式。

## 架构

### 静态架构

```mermaid
flowchart TB
    subgraph Spaces["MQTT 客户端"]
        direction LR
        subgraph SP1["客户端空间 1 \n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C1a["Client 1-A"] <-->|基于ACL互通| C1b["Client 1-B"]
        end
        subgraph SP2["客户端空间 2\n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C2a["Client 2-A"] <-->|基于ACL互通| C2b["Client 2-B"]
        end
        subgraph SP3["客户端空间 3\n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C3a["Client 3-A"] <-->|基于ACL互通| C3b["Client 3-B"]
        end
        subgraph SP4["客户端空间 4\n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C4a["Client 4-A"] <-->|基于ACL互通| C4b["Client 4-B"]
        end
        subgraph SP5["客户端空间 5\n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C5a["Client 5-A"] <-->|基于ACL互通| C5b["Client 5-B"]
        end
        subgraph SP6["客户端空间 6\n 由同一个空间顶级证书\n来签发所有客户端证书\n基于证书链的空间管理和隔绝"]
            direction TB
            C6a["Client 6-A"] <-->|基于ACL互通| C6b["Client 6-B"]
        end

        %% 空间之间基于 ACL 隔绝（水平相邻，虚线）
        %%SP1 <-.->|基于ACL隔绝| SP4
        %%SP2 <-.->|基于ACL隔绝| SP3
        %%SP3 <-.->|基于ACL隔绝| SP4
        %%SP4 <-.->|基于ACL隔绝| SP5
        %%SP5 <-.->|基于ACL隔绝| SP6


    end

    subgraph BrokerCluster["MQTT Broker 开放+无需许可 集群"]
        direction LR
        B1["Broker 节点 1"]
        B2["Broker 节点 2"]
        B3["Broker 节点 3"]
        B4["Broker 节点 4"]
        B5["Broker 节点 5"]
    end

    subgraph RedisCluster["Redis 集群"]
        direction LR
        R1["Redis 节点 1"]
        R2["Redis 节点 2"]
        R3["Redis 节点 3"]
    end

    SP1 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B1
    SP2 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B2
    SP3 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B3
    SP4 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B4
    SP5 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B5
    SP6 -->|mTLS,\n 基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B5

    B1 --> |Broker节点发现\n跨Broker少量消息通信|R1
    B2 --> |Broker节点发现\n跨Broker少量消息通信|R2
    B3 --> |Broker节点发现\n跨Broker少量消息通信|R3
    B4 --> |Broker节点发现\n跨Broker少量消息通信|R1
    B5 --> |Broker节点发现\n跨Broker少量消息通信|R2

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

### Space 证书签发（用例图）

```mermaid
flowchart TB
    Owner["👤 Space 所有者"]
    Device["🔌 设备"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker 节点"]

    subgraph System["Space 证书签发"]
        direction TB
        Create(["创建 Space<br/>定义 ACL"])
        Issue(["签发 Space 证书<br/>内嵌 ACL"])
        Provision(["将证书<br/>配置到设备"])
        Connect(["验证证书链<br/>并执行 ACL"])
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

### 消息路由与 ACL 校验（UML 时序图）

```mermaid
sequenceDiagram
    autonumber
    participant DA as Space A 中的设备
    participant G as mTLS 网关
    participant BA as Broker 节点 A
    participant V as Valkey 集群
    participant BB as Broker 节点 B
    participant DB as Space A 中的设备

    DA->>G: 通过 mTLS 发送 MQTT CONNECT
    G->>G: 从证书链识别 Space A
    G->>BA: 按 Space A 路由连接
    BA->>BA: 认证设备并加载 Space ACL
    DA->>BA: 发布 space-a/room/topic
    BA->>BA: 对 PUBLISH 执行 Space A ACL 校验
    BA->>V: 发布到 Space A 隔离通道
    V-->>BB: 仅投递到同一 Space
    BB->>BB: 对订阅者执行 Space A ACL 校验
    BB-->>DB: 在 Space A 内投递 MQTT PUBLISH
    Note over BA,BB: 消息不会跨越所属 Space 边界
```

每个 Space 都是一个独立的信任域、路由域和策略域。其证书层级、ACL 和消息命名空间与其他 Space 相互隔离。Space 所有者自行管理身份、证书和访问策略，而无需依赖中心化身份提供者。

## Space 设计理念

OTMC 专注于小规模、独立管理的物联网环境。

- 典型部署：每个 Space 约 10 台设备。
- 建议上限：每个 Space 100 台设备。
- 独立的所有权与 PKI 管理。
- 独立的 Space 级 ACL 与消息路由。
- 无中心化账号或租户注册。
- 简洁的身份与访问管理。
- 相同的Space会被路由到相同的Broker节点，减少跨节点通信。

每个 Space 证书都在自定义 X.509 扩展字段中携带该 Space 的 ACL。因此 ACL 与 Space 身份绑定并随证书链传递；Broker 无需中心化 ACL 数据库即可执行单个 Space 的策略。

Space 所有权由密码学方式控制。当前设计有意不支持所有者密钥恢复和所有权转移。

## 技术栈

- **运行时：** Node.js
- **消息协议：** MQTT 5
- **分布式消息：** Valkey / Redis Pub/Sub
- **路由：** 基于 Space 的消息路由
- **访问控制：** 基于 Space 的 ACL，内嵌于 Space 证书自定义扩展字段
- **安全：** TLS / mTLS / PKI / X.509
- **身份：** 基于 Space 的加密身份
- **Dashboard：** Vue.js / Vite

## 项目愿景

OTMC 旨在让安全的物联网消息基础设施变得开放且易于获取。

OTMC 不依赖中心化平台来管理每台设备和每个租户，而是让独立的 Space 在共享消息网络中建立各自的身份、ACL 与信任关系，同时保持各个 Space 相互隔离。

**创建你的 Space。掌控你的身份。连接你的设备。**

## 项目

GitHub: https://github.com/WatorVapor/otmc.broker
