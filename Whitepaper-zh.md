# OTMC Broker 白皮书

**开放、无需许可的 MQTT 网络**

OTMC（Open Trustless MQTT Cluster，开放去信任 MQTT 集群）是一套面向小规模物联网环境的开放、分布式 MQTT 消息基础设施。

它使任何人都能够创建并运营自己的 MQTT Space，而无需中心化注册或授权。每个 Space 维护独立的加密所有权、身份管理、消息路由与访问控制，同时共同参与一个共享的分布式 MQTT 网络。

在 OTMC 中，每个 Space 采用 **Top / Intermediate / Leaf 三层身份与权限空间**。三层身份均由 mTLS 客户端证书公钥的 **SPKI SHA-256 指纹的 Base58 编码**生成，并直接映射为 MQTT Topic 路径。Broker 通过私钥签名挑战确认节点所属层级，再按层级授予发布权限；当 Leaf 节点缺少 Intermediate 私钥时，可由 Intermediate 节点签发**绑定 Leaf 身份、限定 scope、短有效期**的委托令牌，Leaf 通过 MQTT 5 增强认证（`AUTH`，原因码 `0x19`）提交令牌，从而在连接不断开的情况下临时提升发布权限。订阅权限默认以 `{Top}/#` 作为 Space 内的基础权限，Space 所有者也可以自行定制，并将包含发布/订阅规则的 ACL 写入 Space 证书的自定义扩展字段，由 Broker 在 `SUBSCRIBE` 时按证书内嵌 ACL 强制校验。

---

## 核心特性

- **无需许可的 Space 创建** — 任何人都可以创建 MQTT Space，无需中心化账号注册或管理员审批。
- **Space 独立性** — 每个 Space 都是独立的信任域、路由域和策略域，拥有各自的证书颁发机构、设备身份、ACL 和消息命名空间。
- **自主主权所有权** — 每个 Space 都拥有自己的加密所有者身份。所有权与管理由 Space 所有者控制。
- **独立 PKI** — 每个 Space 维护自己的证书颁发机构和设备身份层级。
- **三层身份与权限空间** — 每个 Space 内包含 Top、Intermediate、Leaf 三层；三层身份由证书公钥指纹生成，并映射为 Topic 路径 `{Top}/{Intermediate}/{Leaf}/...`。
- **基于公钥指纹的 Topic 命名空间** — 层级 ID 为 `Base58(SHA-256(SPKI_DER))`，使用 Base58 编码以避免与 MQTT Topic 分隔符 `/`、通配符 `#`、`+` 冲突。
- **私钥签名挑战** — 节点通过持有对应层级私钥完成 Broker 发起的签名挑战，从而证明其属于该层级。
- **层级发布权限** — Leaf 私钥挑战通过可获得 `{Top}/{Intermediate}/{Leaf}/#` 发布权限；Intermediate 私钥挑战通过可获得 `{Top}/{Intermediate}/#`；Top 私钥挑战通过可获得 `{Top}/#`。
- **基础订阅权限与自定义订阅 ACL** — Space 内客户端的默认订阅基础权限为 `{Top}/#`；Space 所有者可自行定制订阅规则并写入 Space 证书的自定义扩展字段，Broker 在 `SUBSCRIBE` 时按证书内嵌 ACL 校验。
- **委托签名授权** — 没有 Intermediate 私钥的 Leaf 可请求 Intermediate 节点签发委托令牌，令牌绑定 Leaf 身份、Topic scope、nonce 与过期时间。
- **MQTT 5 增强认证与重新认证** — 支持通过 `AUTH` 报文（原因码 `0x19 Re-authenticate`）在连接存续期间提交新凭证或委托令牌，由 Broker 刷新该连接的发布 ACL，无需断开连接。
- **基于身份的安全机制** — 设备认证与 MQTT 访问控制基于加密身份和证书。
- **基于 Space 的路由** — 消息根据已认证客户端证书链所标识的 Space 进行路由。属于某个 Space 的消息绝不会投递到其他 Space。
- **基于 Space 的 ACL** — 访问控制按 Space 定义，并由 Broker 对发布和订阅进行强制校验；发布权限由层级挑战决定，订阅权限默认 `{Top}/#` 并可由 Space 证书内嵌 ACL 定制。
- **证书内嵌 ACL** — Space 的发布与订阅 ACL 保存在 Space 证书的自定义 X.509 扩展字段（OID `1.3.6.1.4.1.99999.1.1`，UTF-8 JSON）中。ACL 与 Space 身份一同被签名，随 Space 证书文件保存和传递，任何篡改都会使证书链失效。
- **分布式 MQTT 集群** — 面向多个 Broker 节点之间的消息路由与通信，节点间使用按 Space 隔离的通道。
- **开放参与** — 独立开发者和物联网项目都可以加入网络。

---

## 非目标声明

- **非大规模物联网** — OTMC 设计用于小规模、独立管理的物联网环境。每个 Space 典型部署约 10 台设备，建议上限为 100 台设备。
- **非中心化身份提供者** — OTMC 不依赖中心化身份提供者或租户注册。每个 Space 都独立管理自己的身份、证书和访问策略。
- **非中心化 ACL 数据库** — OTMC 不依赖中心化 ACL 数据库。每个 Space 的 ACL 都内嵌在其证书中，Broker 无需中心化数据库即可执行单个 Space 的策略。
- **非所有权转移** — OTMC 当前设计不支持 Space 所有者密钥恢复或所有权转移。所有权由密码学方式控制。
- **非复杂身份管理** — OTMC 旨在简化身份与访问管理。每个 Space 都是独立的信任域、路由域和策略域，避免了复杂的中心化身份管理。
- **非复杂消息路由** — OTMC 的消息路由基于 Space 的身份和 ACL，避免了复杂的中心化路由策略。每个 Space 的消息都严格隔离，确保安全性和隐私性。
- **MQTT 5 协议** — OTMC 使用 MQTT 5 协议。
  - 支持 QoS0
  - 支持 MQTT 5 增强认证（`AUTH` 报文）用于签名挑战与权限刷新
  - 不支持 QoS1、QoS2、遗嘱消息等特性，确保可靠的消息传递和灵活的通信模式

---

## 架构

### 静态架构

```mermaid
flowchart TB
    subgraph Spaces["MQTT 客户端"]
        direction LR
        subgraph SP1["Space 1\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C1a["Client 1-A"] <-->|基于ACL互通| C1b["Client 1-B"]
        end
        subgraph SP2["Space 2\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C2a["Client 2-A"] <-->|基于ACL互通| C2b["Client 2-B"]
        end
        subgraph SP3["Space 3\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C3a["Client 3-A"] <-->|基于ACL互通| C3b["Client 3-B"]
        end
        subgraph SP4["Space 4\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C4a["Client 4-A"] <-->|基于ACL互通| C4b["Client 4-B"]
        end
        subgraph SP5["Space 5\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C5a["Client 5-A"] <-->|基于ACL互通| C5b["Client 5-B"]
        end
        subgraph SP6["Space 6\nTop / Intermediate / Leaf 三层\n基于证书链的空间管理和隔绝"]
            direction TB
            C6a["Client 6-A"] <-->|基于ACL互通| C6b["Client 6-B"]
        end
    end

    subgraph BrokerCluster["MQTT Broker 开放+无需许可 集群"]
        direction LR
        B1["Broker 节点 1"]
        B2["Broker 节点 2"]
        B3["Broker 节点 3"]
        B4["Broker 节点 4"]
        B5["Broker 节点 5"]
    end

    subgraph RedisCluster["Valkey / Redis 集群"]
        direction LR
        R1["Valkey 节点 1"]
        R2["Valkey 节点 2"]
        R3["Valkey 节点 3"]
    end

    SP1 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B1
    SP2 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B2
    SP3 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B3
    SP4 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B4
    SP5 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B5
    SP6 -->|mTLS,\n基于空间证书公钥\n路由Broker\n分配MQTT的ACL| B5

    B1 --> |Broker节点发现\n跨Broker少量消息通信|R1
    B2 --> |Broker节点发现\n跨Broker少量消息通信|R2
    B3 --> |Broker节点发现\n跨Broker少量消息通信|R3
    B4 --> |Broker节点发现\n跨Broker少量消息通信|R1
    B5 --> |Broker节点发现\n跨Broker少量消息通信|R2

    style Spaces fill:#FAFAFA,stroke:#888,stroke-width:2px,color:#333
    style BrokerCluster fill:#E8F4FD,stroke:#2A7,stroke-width:2px,color:#035
    style RedisCluster fill:#FDEDE8,stroke:#D63,stroke-width:2px,color:#830
```

### 三层身份与权限空间

每个 Space 内部采用三层身份结构：

```text
Space（Top）
  │
  ├── Intermediate
  │     ├── Leaf
  │     ├── Leaf
  │     └── ...
  │
  └── Intermediate
        └── Leaf
```

三层身份 ID 由证书公钥指纹生成：

```text
T = Base58( SHA-256( SPKI_DER(top 公钥) ) )
I = Base58( SHA-256( SPKI_DER(intermediate 公钥) ) )
L = Base58( SHA-256( SPKI_DER(leaf 公钥) ) )
```

- 使用 **SPKI DER 公钥**而非整张证书做 hash，避免证书续期导致 Topic 层级变化。
- 使用 Bitcoin Base58 字母表：`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`，不含 `0 O I l + / =`，不与 MQTT Topic 分隔符 `/`、通配符 `#`、`+` 冲突。
- MQTT Topic 大小写敏感，Broker 与客户端不得对 Base58 ID 做大小写归一化。
- 建议至少保留 160 bit（20 字节）指纹；若截断，全网必须使用统一截断规则。

Topic 路径即层级身份路径：

```text
{T}/{I}/{L}/telemetry
{T}/{I}/{L}/cmd
{T}/{I}/line1/status
{T}/global/announcement
```

权限树：

```text
{T}/#                       ← Top 私钥挑战通过
└── {T}/{I}/#               ← Intermediate 私钥挑战通过
    └── {T}/{I}/{L}/#       ← Leaf 私钥挑战通过
```

> 注意：`#` 仅出现在 ACL 匹配模式中，实际 PUBLISH / SUBSCRIBE Topic 不能包含 `#`。

发布权限由私钥签名挑战证明的层级决定，而订阅权限默认授予 Space 级基础权限 `{T}/#`。Space 所有者可在 Space 证书的自定义扩展字段中写入自定义 ACL 来收窄或调整订阅范围（例如收窄为 `{T}/{I}/#` 或 `{T}/{I}/{L}/#`），Broker 以证书内嵌 ACL 为准执行校验。

### 层级绑定与信任

公钥指纹只证明“我是这个公钥”，**不证明** `I` 属于 `T`、`L` 属于 `I`。层级绑定必须由以下之一证明：

- Space 证书链：Top 证书签发 Intermediate 证书，Intermediate 证书签发 Leaf 证书；
- Space 注册表：Broker 维护 `T → I → L` 的授权记录；
- 上级私钥签名：Top 对 `I` 的公钥指纹签名，Intermediate 对 `L` 的公钥指纹签名。

Broker 在认证阶段必须同时校验：

1. 当前 mTLS 证书公钥指纹的 Base58 值等于 Topic 中对应层级的 ID；
2. 该层级 ID 确实属于其父层级；
3. 证书链或注册表记录未被篡改。

### Space 证书签发（用例图）

```mermaid
flowchart TB
    Owner["👤 Space 所有者"]
    Device["🔌 设备"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker 节点"]

    subgraph System["Space 证书签发"]
        direction TB
        Create(["创建 Space<br/>定义发布与订阅 ACL"])
        Issue(["签发 Space 证书<br/>内嵌 ACL<br/>默认订阅 {T}/#"])
        Provision(["将证书<br/>配置到设备"])
        Connect(["验证证书链<br/>加载证书内嵌 ACL<br/>并执行 ACL"])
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

### 签名挑战与权限提升（UML 时序图）

```mermaid
sequenceDiagram
    autonumber
    participant D as Leaf 设备
    participant B as Broker
    participant V as Valkey 集群

    D->>B: mTLS CONNECT（证书公钥指纹 = L）
    B->>B: 从证书链识别 Space T 与层级 L
    B-->>D: AUTH 挑战（nonce, method）
    D->>B: AUTH 响应（leaf 私钥签名）
    B->>B: 验证签名，确认持有 leaf 私钥
    B-->>D: CONNACK Success<br/>PUB ACL = {T}/{I}/{L}/#<br/>SUB ACL = 证书内嵌 ACL / 默认 {T}/#
    D->>B: PUBLISH {T}/{I}/{L}/telemetry
    B->>B: 按 Leaf 发布 ACL 校验
    D->>B: SUBSCRIBE {T}/{I}/telemetry
    B->>B: 按证书内嵌订阅 ACL 校验
    B->>V: 发布到 Space T 隔离通道
    V-->>B: 投递到同 Space 订阅者
```

### Intermediate 私钥挑战提升权限

```mermaid
sequenceDiagram
    autonumber
    participant I as Intermediate 节点
    participant B as Broker

    I->>B: mTLS CONNECT（证书公钥指纹 = I）
    B-->>I: AUTH 挑战（nonce, method）
    I->>B: AUTH 响应（intermediate 私钥签名）
    B->>B: 验证签名，确认 I 属于 T
    B-->>I: CONNACK Success<br/>PUB ACL = {T}/{I}/#<br/>SUB ACL = 证书内嵌 ACL / 默认 {T}/#
    I->>B: PUBLISH {T}/{I}/line1/status
    B->>B: 按 Intermediate ACL 校验通过
```

### Leaf 委托签名：无 Intermediate 私钥时临时提升权限

```mermaid
sequenceDiagram
    autonumber
    participant L as Leaf 节点
    participant I as Intermediate 节点
    participant B as Broker

    L->>I: 请求委托签名<br/>subject=L, scope={T}/{I}/#, nonce=N1, exp=T1
    I->>I: 用 intermediate 私钥签名 delegation token
    I-->>L: delegation token
    L->>B: AUTH（Reason=0x19 Re-authenticate）<br/>携带 delegation token
    B->>B: 验证：<br/>- H(pubI)==I 且 I 属于 T<br/>- H(pubLeaf)==L 且 L 属于 I<br/>- intermediate 签名有效<br/>- scope 不越权<br/>- nonce/exp 有效
    B-->>L: AUTH Success
    B->>B: 为当前连接临时刷新 PUB ACL<br/>= {T}/{I}/#（带过期时间）
    L->>B: PUBLISH {T}/{I}/line1/status
    B->>B: 按临时 ACL 校验通过
```

委托令牌建议结构：

```text
delegation = Sign_intermediate(
  version        = "otmc-acl-delegation/v1",
  audience       = broker_id,
  top            = T,
  intermediate   = I,
  subjectLeaf    = L,
  clientId       = <当前 MQTT client_id>,
  scope          = "{T}/{I}/#",   // 或更窄：{T}/{I}/{L}/#
  nonce          = <Broker 挑战 nonce>,
  issuedAt       = <时间戳>,
  expiresAt      = <短有效期>,
  purpose        = "publish_delegation"
)
```

安全约束：

- 委托令牌必须绑定当前 Leaf 的 `clientId` 与公钥指纹 `L`，防止被其他节点冒用。
- `scope` 不得超过 `{T}/{I}/#`，Intermediate 不能借委托把 Top 权限转授出去。
- 委托链建议只允许一层：Intermediate 签发给 Leaf；不允许 Leaf 再转委托。
- 委托令牌有效期应短，便于权限回收。
- Broker 需要校验该 Intermediate 是否被允许向该 Leaf 委托（可通过 Space ACL 中的委托策略字段声明）。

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
    G->>G: 从证书链识别 Space A 与层级
    G->>BA: 按 Space A 路由连接
    BA->>BA: 认证设备并加载 Space 证书内嵌 ACL
    DA->>BA: 发布 {T}/{I}/{L}/topic
    BA->>BA: 按层级发布 ACL 校验 PUBLISH
    BA->>V: 发布到 Space A 隔离通道
    V-->>BB: 仅投递到同一 Space
    BB->>BB: 按 Space 证书内嵌订阅 ACL 校验 SUBSCRIBE
    BB-->>DB: 在 Space A 内投递 MQTT PUBLISH
    Note over BA,BB: 消息不会跨越所属 Space 边界
```

每个 Space 都是一个独立的信任域、路由域和策略域。其证书层级、ACL 和消息命名空间与其他 Space 相互隔离。Space 所有者自行管理身份、证书和访问策略，而无需依赖中心化身份提供者。

---

## 身份与权限模型

### 三层发布权限

| 证明方式 | 发布 ACL 模式 | 说明 |
|---|---|---|
| Leaf 私钥签名挑战通过 | `{T}/{I}/{L}/#` | 只能发布自己 Leaf 范围 |
| Intermediate 私钥签名挑战通过 | `{T}/{I}/#` | 可发布整个 Intermediate 范围 |
| Top 私钥签名挑战通过 | `{T}/#` | 可发布整个 Space |
| Leaf + Intermediate 委托令牌 | `{T}/{I}/#` 或更窄 | 临时提升，带过期时间 |

### 订阅权限与证书内嵌 ACL

OTMC 将发布权限与订阅权限分开建模：

- **发布权限**由私钥签名挑战按层级确定，Leaf / Intermediate / Top 分别获得 `{T}/{I}/{L}/#`、`{T}/{I}/#`、`{T}/#`。
- **基础订阅权限**默认授予 Space 内的客户端 `{T}/#`，允许其订阅本 Space 命名空间下的任意 Topic，但不会跨越 Space 边界。
- **自定义订阅权限**由 Space 所有者自行定义：在创建 Space、签发 Space 证书时，将发布/订阅 ACL 写入 Space 证书的自定义 X.509 扩展字段（OID `1.3.6.1.4.1.99999.1.1`，UTF-8 JSON）。ACL 随证书一起被签名并保存在 Space 证书文件中，无法在不破坏证书链的情况下被篡改。
- Broker 在认证时从客户端提交的证书链中读取该扩展并加载 ACL。`SUBSCRIBE` 必须匹配证书内嵌的订阅规则，否则返回 `SUBACK 0x87 Not authorized`。自定义规则只能位于 `{T}` 命名空间内，不能把权限扩展到其他 Space。

证书内嵌 ACL 示例（占位符 `{T}` / `{I}` / `{L}` 由 Broker 按证书链公钥指纹填充；未声明 `sub` 规则时使用默认 `{T}/#`）：

```json
{
  "version": 1,
  "type": "ceiling",
  "namespace": "{T}",
  "pub": ["{T}/{I}/{L}/#"],
  "sub": ["{T}/#"]
}
```

Space 所有者可将 `sub` 改为更窄的模式（例如 `["{T}/{I}/#"]` 或 `["{T}/{I}/{L}/#"]`）来限制订阅范围。修改 ACL 需要重新签发携带新扩展字段的 Space 证书；客户端重新连接或重新认证后按新证书中的 ACL 生效。

### 权限刷新流程

1. **首次连接**：mTLS 握手证明持有证书私钥；Broker 从证书链计算 `T/I/L`，匹配 Topic 路径并读取 Space 证书自定义扩展字段中的 ACL；MQTT 5 增强认证可附加签名挑战，确认节点确实持有对应层级私钥；`CONNACK` 后授予发布权限与订阅权限（订阅默认 `{T}/#`，或采用证书内嵌的自定义订阅 ACL）。
2. **权限提升**：Leaf 收到 Intermediate 签发的委托令牌后，主动发送 `AUTH` 报文（原因码 `0x19 Re-authenticate`）提交令牌；Broker 验证通过后，为该连接刷新临时发布 ACL。
3. **权限回收**：委托令牌过期、连接断开或再次 `AUTH` 刷新为低权限时，临时 ACL 失效。

### 与 MQTT 5 增强认证的对应关系

| MQTT 5 元素 | 在 OTMC 中的用途 |
|---|---|
| `CONNECT` 中的 `Authentication Method` | 声明 Space 使用的挑战方法 |
| `AUTH` 原因码 `0x18 Continue authentication` | 挑战-响应交换中继续认证 |
| `AUTH` 原因码 `0x19 Re-authenticate` | 客户端主动发起重新认证，提交新挑战响应或委托令牌 |
| `CONNACK` / `AUTH` 成功 | Broker 刷新该连接的发布 ACL 与按证书内嵌 ACL 生效的订阅 ACL |

约束：

- 重新认证必须使用与首次 `CONNECT` 相同的 `Authentication Method`。
- 重新认证由客户端主动发起；Broker 不能主动要求客户端重新认证。
- 重新认证失败时，应发送带错误码的 `DISCONNECT` 并关闭连接。
- 重新认证成功后，ACL 按新凭证及当前证书链刷新；因此委托令牌必须明确携带目标 `scope`，避免权限被意外清空或扩大。

---

## Space 设计理念

OTMC 专注于小规模、独立管理的物联网环境。

- 典型部署：每个 Space 约 10 台设备。
- 建议上限：每个 Space 100 台设备。
- 独立的所有权与 PKI 管理。
- 独立的 Space 级 ACL 与消息路由。
- 无中心化账号或租户注册。
- 简洁的身份与访问管理。
- 相同的 Space 会被路由到相同的 Broker 节点，减少跨节点通信。
- 每个 Space 内采用 Top / Intermediate / Leaf 三层身份，Topic 路径即公钥指纹路径。
- 层级权限通过私钥签名挑战获得；Leaf 缺 Intermediate 私钥时可通过委托令牌临时提升。

每个 Space 证书都在自定义 X.509 扩展字段中携带该 Space 的 ACL（包含发布与订阅规则）。未写入自定义订阅规则时，订阅权限默认为基础权限 `{T}/#`；Space 所有者可在证书中自行定制订阅 ACL。因此 ACL 与 Space 身份绑定并随证书链传递；Broker 无需中心化 ACL 数据库即可执行单个 Space 的策略。

Space 所有权由密码学方式控制。当前设计有意不支持所有者密钥恢复和所有权转移。

---

## 技术栈

- **运行时：** Node.js
- **消息协议：** MQTT 5
- **分布式消息：** Valkey / Redis Pub/Sub
- **路由：** 基于 Space 的消息路由
- **访问控制：** 基于 Space 与三层身份的发布/订阅 ACL，内嵌于 Space 证书自定义扩展字段；订阅默认基础权限 `{T}/#`，支持证书内自定义
- **身份标识：** `Base58(SHA-256(SPKI_DER))` 公钥指纹
- **权限提升：** 私钥签名挑战 + Intermediate 委托签名 + MQTT 5 `AUTH` 重新认证
- **安全：** TLS / mTLS / PKI / X.509
- **身份：** 基于 Space 的加密身份
- **Dashboard：** Vue.js / Vite

---

## 项目愿景

OTMC 旨在让安全的物联网消息基础设施变得开放且易于获取。

OTMC 不依赖中心化平台来管理每台设备和每个租户，而是让独立的 Space 在共享消息网络中建立各自的身份、ACL 与信任关系，同时保持各个 Space 相互隔离。

**创建你的 Space。掌控你的身份。连接你的设备。**

---

## 项目

GitHub: https://github.com/WatorVapor/otmc.broker

---

## 附：术语表

| 术语 | 含义 |
|---|---|
| Space | 一个独立的信任域、路由域和策略域，对应 Top 层 |
| Top | Space 顶级身份，发布范围 `{T}/#` |
| Intermediate | 中间层身份，发布范围 `{T}/{I}/#` |
| Leaf | 叶子设备身份，发布范围 `{T}/{I}/{L}/#` |
| T / I / L | Top / Intermediate / Leaf 的公钥指纹 Base58 ID |
| 签名挑战 | Broker 发 nonce，节点用对应层级私钥签名，证明持有该私钥 |
| 委托令牌 | Intermediate 用私钥签发的、绑定 Leaf 与 scope 的短期授权凭证 |
| 重新认证 | 客户端通过 `AUTH(0x19)` 主动发起的权限刷新流程 |
| 订阅 ACL | 控制可订阅的 Topic 范围；默认基础权限为 `{T}/#`，可由 Space 证书内嵌 ACL 定制 |
| 证书内嵌 ACL | 保存在 Space 证书自定义扩展字段（OID `1.3.6.1.4.1.99999.1.1`，UTF-8 JSON）中的发布/订阅规则 |