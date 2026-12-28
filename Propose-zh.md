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

## 架构

### 静态架构（流程图）

```mermaid
flowchart LR
    Space["Space<br/>所有者密钥 · CA · 内嵌 ACL"] -->|签发证书| Device["设备"]
    Device -->|"MQTT 5 mTLS"| Broker["Broker 节点"]
    Broker -->|"验证证书链 · 执行 ACL"| Space
    Broker <-->|"按 Space 隔离的消息"| Valkey[("Valkey 集群")]
```

### Space 证书签发（用例图）

```mermaid
flowchart LR
    Owner(["Space 所有者"])
    Device(["设备"])
    Service["SpaceService"]
    Broker["Broker 节点"]

    subgraph System["Space 证书签发"]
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
