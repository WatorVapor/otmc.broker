# OTMC Broker 发展计划

> 依据：`Whitepaper-zh.md`（并与 `Whitepaper.md` / `Whitepaper-ja.md` 保持同步）以及当前仓库实现（截至 2026-12-29）。
> 规划方式：分为 4 个阶段，每个阶段约 1 个月；阶段 1 优先级最高，阶段 4 优先级最低，所有低优先级事项统一归入阶段 4。

## 1. 现状基线

### 已具备的能力

- **接入链路**：`HAProxy_Gate` 在 `:8883` 终止客户端 mTLS，按证书链公钥哈希做 DHT 路由；`Nginx_Broker` 在 `:18883` 转 TLS；`Nodejs_Broker` 监听 UDS；`WebSocket_Gate` 提供浏览器 WebSocket 入口；`SpaceService` 提供证书签发 API。
- **三层身份**：Broker 从根优先重建的证书链中取最深 3 张证书，计算 `Base58(SHA-256(SPKI_DER))`，得到 `T/I/L` 层级 ACL；发布权限由 MQTT 5 `AUTH` 原因码 `0x18` 的签名挑战决定；`CONNACK` 通过 `userProperties.acl` 返回 ACL。
- **Space 证书内嵌 ACL**：Dashboard/SpaceService 已能在签发 Space 证书时复制 OID `1.3.6.1.4.1.99999.1.1`（UTF-8 JSON）扩展。
- **节点内集群基础**：Broker 向 Valkey 广告端点，`dynamic-backend` 已支持 backend 配置的新增、变更与删除；Broker 通过 Valkey Pub/Sub 做跨进程消息广播与订阅事件同步。

### 主要差距（相对白皮书）

| 差距 | 当前实现 | 目标 | 阶段 |
|---|---|---|---|
| 证书内嵌 ACL 执行 | 签发端写入了扩展，但 Broker 未读取/执行 | 按证书扩展强制校验 `SUBSCRIBE`/`PUBLISH`，默认订阅 `{T}/#` | 阶段 1 |
| 三层绑定与 Space 隔离 | 仅取最深 3 个哈希，未显式确认 Top/Intermediate/Leaf 对应关系与 Space 边界 | 严格校验 `T→I→L` 绑定和 Space 命名空间边界 | 阶段 1 |
| 会话状态与匹配正确性 | `ClientTopic` 精确订阅存在时通配订阅丢失；重叠订阅重复投递；模块级全局 Map；解析器未设置 `protocolVersion: 5` | 正确 MQTT 通配匹配、去重、实例隔离、兼容独立 `AUTH` 报文 | 阶段 1 |
| 委托签名与重新认证 | 无委托令牌、无 `AUTH 0x19 Re-authenticate` 权限刷新 | 委托令牌校验、临时 ACL 与过期回收、重新认证流程 | 阶段 2 |
| 委托签发工具与 SpaceService 清理 | `SpaceService` 只签发 `space-1st-level`（Space Top）属预期设计，代码残留无用的 `authenticateBearer`/`SIGN_TOKEN`；缺少 Intermediate 本地签发委托令牌的配套工具 | 删除 Bearer 残留代码（保持开放注册 + PoW 防滥用）；提供 Intermediate 本地签委托令牌、Leaf 提交委托的工具链 | 阶段 2 |
| 跨 Broker 路由与隔离 | 所有消息广播到全局通道，未按 Space 隔离，未利用远端订阅表 | Space 隔离通道/定向路由，Space 间零泄漏 | 阶段 3 |
| 入口一致性 | HAProxy 与 `WebSocket_Gate` 选择后端使用的哈希目标不一致；WebSocket 网关启动时静态读取 backend 且依赖重启 | 统一 Space Top 哈希路由规则，backend 动态刷新 | 阶段 3 |
| 运维与配置 | 主机地址/证书路径/Valkey 配置硬编码；部分 TLS 校验宽松；compose 中存在过期/不可用服务；无 CI/一致性测试 | 配置外置、TLS 收紧、compose 修复、基础 CI 与端到端测试 | 阶段 3 |
| 其余低优先级能力 | 半实现的 QoS 2、无可观测性/限流、无兼容认证/联邦规范、C++ 原型未接入 | 协议边界清理、可观测性、一致性测试与可选联邦 | 阶段 4 |

## 2. 阶段总览

| 阶段 | 周期 | 优先级 | 主题 | 核心交付 |
|---|---|---|---|---|
| 阶段 1 | 约 1 个月 | 最高（P0） | 信任根、证书内嵌 ACL 与三层身份强制 | Broker 严格执行 Space 证书 ACL 与三层边界，基础协议/会话缺陷修复 |
| 阶段 2 | 约 1 个月 | 高（P1） | 委托签名、`AUTH 0x19` 重新认证与委托工具链 | Leaf 可临时提升权限并可回收；Intermediate 可在本地签发委托令牌 |
| 阶段 3 | 约 1 个月 | 中（P2） | 多节点集群路由、Space 隔离与入口一致性 | 跨 Broker 按 Space 隔离与定向路由；入口路由一致、backend 动态同步 |
| 阶段 4 | 约 1 个月 | 最低（P3） | 低优先级 backlog：协议清理、可观测性、生态、兼容认证与可选联邦 | 所有剩余低优先级事项，逐项评估后实施 |

## 3. 阶段详述

### 阶段 1（第 1 个月，最高优先级）：证书内嵌 ACL 与三层身份强制

> **P0 修复完成日期：2026-12-31**

**目标**：让 Broker 完全以白皮书规定的 Space 证书、三层身份与 ACL 模型为准，关闭当前“证书扩展只写不读”和会话匹配错误造成的安全/正确性缺口。

**工作项**

1. **读取并强制 Space 证书内嵌 ACL**
   - 从证书链中的 Space 证书解析 OID `1.3.6.1.4.1.99999.1.1` 的 UTF-8 JSON，校验 `version`、`type`、`namespace`、`pub`、`sub` 结构。
   - 按当前连接证书链填充 `{T}` / `{I}` / `{L}` 占位符；扩展缺失、无法读取、格式错误、版本/类型不支持或越出 `{T}` 命名空间时，不能放大权限也不能按原样接受：记录原因并回退到默认 ceiling ACL（与白皮书和 README 一致）。
   - 订阅以证书内嵌 `sub` 规则为准，未声明时默认 `{T}/#`；发布同时受层级签名挑战结果限制，证书 `pub` 规则只能收窄、不能越过签名挑战获得的层级上限。
   - `SUBSCRIBE` 不匹配时返回 `SUBACK 0x87`；`PUBLISH` 不匹配时按 MQTT 5 规则拒绝；`CONNACK` 返回最终生效 ACL。
   - 与 `SpaceService` / Dashboard 页面使用的扩展模板统一 schema，并更新文档。
2. **严格三层绑定与 Space 边界**
   - 明确识别链中 Top / Intermediate / Leaf 三张证书，分别验证 `Base58(SHA-256(SPKI_DER))` 得到 `T/I/L`，确保 `Top` 签发 `Intermediate`、`Intermediate` 签发 `Leaf`。
   - 发布、订阅与本地投递均校验消息 Topic 位于当前 Space `{T}` 内，禁止跨 Space 投递。
   - 保持签名挑战时间窗在代码、文档与规范中统一为 5 分钟，并保留 nonce 一次性消费与 `clientId` 绑定。
3. **修复 Broker 会话与协议正确性**
   - 解析器设置 `protocolVersion: 5`，确保连接建立后的独立 `AUTH` 报文可解析；修正 `AUTH` 错误路径与连接关闭行为。
   - 修复 `ClientTopic.getSubscriptions()`：精确订阅与通配订阅同时命中时不能遗漏，多个重叠通配规则不得重复投递，短字面量订阅不得误当前缀匹配。
   - 移除 `ClientAcl` / `ClientTopic` / `ClientCollector` 的模块级共享状态，改为可注入/按进程或会话隔离的实例状态；补齐断开清理（endpoint 刷新定时器收尾归入阶段 3 的进程退出项）。
   - 对白皮书明确不支持的能力（QoS 1/2、遗嘱、保留消息等）做清晰拒绝或降级处理，避免半实现路径误导客户端。
4. **测试**
   - 为内嵌 ACL 解析与无效扩展回退默认、越权拒绝、三层证书链绑定、通配订阅匹配与去重、跨 Space 拒绝、挑战 nonce 一次性消费、签名挑战时间窗补充 `node:test` 单元与集成测试。
   - 使用真实 `openssl` 临时生成 CA/证书链做端到端测试，不依赖生产证书。

**验收标准**

- 携带自定义 `sub` ACL 的 Space 证书连接后，只能订阅证书允许范围；未携带扩展时默认 `{T}/#`。
- 越权/畸形/跨 Space 的证书扩展不能扩大权限：Broker 与扩展缺失时一致地回退到默认 ceiling ACL，且 `PUBLISH` 无法越过层级与证书 ACL。
- 精确与通配订阅同时存在时消息不丢失、不重复；独立 `AUTH` 报文可被正确处理。
- 新增测试全部通过；阶段 2 所需的数据结构（如委托策略字段）已预留接口。

---

### 阶段 2（第 2 个月，高优先级）：委托签名、重新认证与委托工具链

**目标**：实现白皮书中 Leaf 缺少 Intermediate 私钥时的委托授权与 `AUTH 0x19` 权限刷新，并提供本地委托签发/使用工具（不改变 SpaceService 开放注册与只签发 Space 一级 CA 的定位）。

**工作项**

1. **委托令牌 v1 校验**
   - 按白皮书定义令牌字段：`version = "otmc-acl-delegation/v1"`、`audience`、`top`、`intermediate`、`subjectLeaf`、`clientId`、`scope`、`nonce`、`issuedAt`、`expiresAt`、`purpose`。
   - Broker 校验：`H(pubI)==I` 且 `I` 属于 `T`；`H(pubLeaf)==L` 且 `L` 属于 `I`；Intermediate 签名有效；`audience` 匹配当前 Broker/节点；令牌绑定当前 `clientId` 与 Leaf 公钥指纹；`scope` 不超过 `{T}/{I}/#`；`nonce` 与 Broker 挑战匹配且一次性；有效期与时钟偏差校验；仅允许一层委托（禁止 Leaf 再转委托）。
   - 从 Space 证书扩展或 Space 策略读取“是否允许该 Intermediate 向该 Leaf 委托”的策略字段。
2. **MQTT 5 `AUTH 0x19 Re-authenticate`**
   - 同一连接上接收客户端发起的 `AUTH` 原因码 `0x19`，要求与首次 `CONNECT` 相同的 `Authentication Method`。
   - 支持提交新的签名挑战响应或委托令牌；验证通过后原子刷新该连接发布 ACL（含临时 `scope` 与过期时间），返回 `AUTH Success`。
   - 验证失败时发送带错误原因码的 `DISCONNECT` 并关闭连接；委托过期、连接断开或重新认证降级时回收临时 ACL，恢复基础权限。
   - 禁止重新认证把权限扩大到证书 ACL / 层级上限之外。
3. **委托签发与客户端参考实现**
   - 提供 Intermediate 节点签发委托令牌的参考实现/CLI（使用 Intermediate 私钥签名），以及 Leaf 请求并提交令牌的流程示例。
   - 更新 `OutTest/client_mtls` 与 `Client_Mqtt/Javascript_Client` 参考客户端，支持 `AUTH 0x19` 重新认证、委托令牌提交与错误处理。
   - 在文档中给出令牌 JSON 示例、nonce/有效期说明与安全约束。
4. **委托工具链与 SpaceService 代码清理**

   > **原“证书生命周期”建议说明（已按设计澄清并撤回）**：原计划中的“Intermediate/Leaf 签发配置、ACL 签发校验、真实鉴权”三项建议不适用于本架构，原因如下：
   > - **为什么 SpaceService 只有 `space-1st-level` 是正确的**：只有 Space 一级 CA（Top）需要由 Broker 侧受信 CA（`client-broker-inter`）签名，才能接入 Broker 的信任链。Space 二级 CA（Intermediate）由 Space Top 私钥签发、Leaf 由 Intermediate 私钥签发；这些上级 CA 私钥由 Space 所有者/各 Intermediate 节点自己保管，必须在本地签发（Dashboard `edge/leader` 已按 `remote: false` 在本地生成 openssl 命令，`browser/follower` 支持导入证书链）。若由 SpaceService 远程代签 Intermediate/Leaf，反而要求把私钥交给 SpaceService，违背私钥自持模型。Broker 侧通过验证 `T→I→L` 证书链来确认归属，不需要中心化的 SpaceService 代签。
   > - **为什么不需要 `authenticateBearer` / 真实鉴权**：OTMC 的 Space 创建是开放注册——任何人都可以申请一个属于自己的新 Space（生成新的独立 Top 命名空间 `{T}`，不会影响其他 Space）。滥用防护由现有的一次性 PoW 完成即可，因此直接删除残留的 `authenticateBearer` 与 `allowedBearer`/`SIGN_TOKEN`。
   > - **为什么不需要“签发时 ACL 越权校验”**：Space Top 证书定义的就是 `{T}` 这个 Space 的命名空间本身，其 ACL 天花板由 Space 所有者自行设定，不存在“越出上级 Space”的问题；而 Broker 在连接认证时已经会校验扩展的 schema 与 namespace，并在异常/越界时回退到默认 ceiling ACL。

   **本阶段实际工作**：
   - 删除 SpaceService 中的 `authenticateBearer`、`allowedBearer` 与 `SIGN_TOKEN` 残留代码，并同步更新 `openapi.yaml`、测试与 README（接口保持开放注册 + PoW）。PoW 跨进程/重启共享存储仅作为可选的运维增强，不属于鉴权需求。
   - 提供 Intermediate 节点在本地用 Intermediate 私钥签发委托令牌的 CLI/脚本，以及 Leaf 导入证书链/委托令牌并提交 `AUTH 0x19` 的使用示例（与上方工作项 3 对齐）。
   - Dashboard 保持现有本地生成 Intermediate/Leaf、ACL 模板编辑与证书链导入导出（`Dashboard/www` 静态页面直接部署），按需补充委托令牌生成/提交的使用指引，保持 `Dashboard/www` 可直接部署。
   - 更新并补充相关 `node:test` 用例（例如确认不带 `Authorization` 头时凭有效 PoW 即可正常签发）。

**验收标准**

- 无 Intermediate 私钥的 Leaf 可获取 Intermediate 在本地签发的短期委托令牌，通过 `AUTH 0x19` 在连接不断开的情况下获得 `{T}/{I}/#`（或更窄）临时发布权限，并在过期/断开/降级后失效。
- 伪造签名、错误 `clientId`、过期/未来时间、`scope` 越权、重复 nonce、Leaf 转委托等均被拒绝并触发正确断开/错误码。
- `SpaceService` 保持开放注册（PoW 防滥用），代码与文档中不再包含 `authenticateBearer`/`SIGN_TOKEN`；Intermediate 本地签发的委托令牌可被 Leaf 正常提交使用；相关单测与端到端测试通过。

---

### 阶段 3（第 3 个月，中优先级）：多节点集群路由、Space 隔离与入口一致性

**目标**：把当前的“全节点广播 + 静态入口配置”升级为符合白皮书的节点内集群与一致入口：同一 Space 路由到同一后端、跨 Space 零泄漏、后端变更无需手工重启。

**工作项**

1. **跨 Broker 的 Space 隔离与定向路由**
   - 将跨 Broker 消息按 Space `T` 划分隔离通道（或至少在校验信封后仅向目标 Space 的 Broker 转发），确保任何消息不会投递到其他 Space。
   - 使用 `broker_pubsub.mjs` 中已有的 `remoteSubscriptions` 表做定向发布/过滤，订阅变更与断连事件带 TTL 清理；避免每消息全量广播。
   - 校验跨 Broker 信封来源 `nodeId`、Topic Space 与发布者 Space 一致；补充多 Broker 集成测试。
2. **统一入口路由规则**
   - 明确并文档化路由键：`Space Top 证书 SPKI DER 的 SHA-256 Base58` 与 `mqtt_backend_<nodeId>` 做完整 XOR 距离；HAProxy Lua、`WebSocket_Gate`、Broker/文档使用同一规则与测试向量。
   - 修正 `WebSocket_Gate` 的 `calculateMqttBackendId()` 当前与 HAProxy 不一致的目标证书选择；统一不同证书链顺序下的结果。
   - 增加共享测试向量，保证 Lua、Node.js 两端路由结果一致。
3. **入口可靠性**
   - `WebSocket_Gate`：backend cfg 支持文件监听/热刷新或定期读取，无 backend 时不再启动即崩；重放缓存在多进程/重启场景下有明确安全语义（共享缓存或更强一次性令牌）；移除无用的 `isValidToken()` 逻辑；建立自己的 `node:test` 测试套件。
   - `HAProxy_Gate/dynamic-backend`：将新增/变更/删除合并为去抖批量 reload，写入 cfg 使用原子替换，减少多次 HUP；明确下线节点的 TTL/探测语义；修复 compose 中 `haproxy-syncbackend` 无法 reload HAProxy 的问题；补充测试。
   - 修复根 compose 中失效/过期的 `mqtt-broker-nodejs`、`valkey` 服务定义，保证按 README 的启动流程可用。
4. **配置与安全基线**
   - 将硬编码的主机 IPv6、端口、Valkey 地址/TLS 选项、证书路径、HAProxy socket 等改为环境变量/配置文件覆盖；默认值保持兼容。
   - 收紧 TLS：在可验证场景启用 CA 校验，移除 `rejectUnauthorized: false` / `insecure: true` 的默认宽松配置；敏感配置与密钥明确挂载方式。
   - 修复进程退出：清理 endpoint 刷新定时器、关闭 socket 与 Valkey 连接、处理陈旧 Unix socket（启动时安全清理）。
5. **端到端验证**
   - 启动双 Broker + Valkey 测试环境：验证跨节点同 Space 发布/订阅、不同 Space 隔离、入口路由一致性、节点下线后 backend 移除。

**验收标准**

- 两个 Broker 节点间，同 Space 客户端能互通，不同 Space 消息零泄漏；跨 Broker 转发不再无条件广播到所有节点。
- 同一 Space 无论经 HAProxy TCP 还是 WebSocket 入口，都选择同一目标后端；路由测试向量在 Lua/Node 两端一致。
- 新增/变更/删除节点无需手工重启入口即可生效；compose 配置校验通过且文档与实际一致。
- 配置可外置且关键 TLS 校验默认开启；单元/端到端测试通过。

---

### 阶段 4（第 4 个月，最低优先级 / Backlog）：协议边界清理、可观测性、生态与可选联邦

**目标**：集中处理所有低优先级、长期改进和生态类工作；每个事项按社区需求与风险重新排序，不阻塞阶段 1–3。

**工作项**

1. **协议边界与实现清理**
   - 明确并落实白皮书非目标：仅支持 QoS 0；QoS 1/2、遗嘱消息、保留消息、持久化、离线会话、所有权转移/密钥恢复均不支持或明确拒绝。
   - 清理当前半实现：QoS 2 的 `PUBREC`/`PUBREL`/`PUBCOMP` 不应让客户端挂起，统一为清晰拒绝/降级或完整协议状态机；移除误导性的 retain/dup 处理；对齐 README 与白皮书中的限制描述。
2. **可观测性与运维**
   - 结构化日志、日志级别、健康检查与基础指标（连接数、发布/拒绝数、跨 Broker 转发、Valkey 状态、证书认证失败原因）。
   - 限流、配额与背压钩子（由节点运营者自行配置和公开政策）；大消息/慢消费者保护；压力测试与安全扫描。
   - 建立基础 CI：安装依赖、运行各包 `node:test`、compose 配置校验、静态检查/格式化（如引入）。
3. **兼容认证与生态治理**
   - 提供 OTMC 一致性/互操作测试套件与 `OTMC Compatible` 兼容认证清单/工具，覆盖证书链、ACL 扩展、委托令牌、重新认证与 QoS 0 行为。
   - 可选节点注册表 schema/规范（自愿登记 Broker ID、公钥、能力、联系方式、互操作结果），不强制登记。
   - 节点运营指南与政策模板、安全披露/CVE 流程、RFC 与 TSC/工作组文档模板、多语言文档同步机制。
4. **可选联邦（实验性）**
   - 在阶段 1–3 稳定后，起草并实现显式可选联邦规范与参考实现：联邦章程、跨节点 Space 路由、委托与 ACL 跨节点表达、黑名单共享、争议/退出机制、Space 证书与 ACL 导出迁移。
   - 默认关闭，不改变“独立部署、互不相关、不自动联邦”的默认状态。
5. **客户端、Dashboard 与原型整理**
   - 完善 JavaScript 客户端/SDK 文档与示例（三层证书、内嵌 ACL、委托、重新认证）；Dashboard 体验与错误提示改进。
   - 对 `CXX_Broker` 原型做取舍：按新协议回归对齐并保留，或明确归档；`WebSocket_Gate` / 其他包的测试脚本统一。
   - 明确文档中的非目标与规模边界（典型 10 台设备/Space，建议上限 100 台），补充部署、备份、监控、迁移指南。

**验收标准**

- 每个 backlog 事项有独立 issue、优先级与验收标准；阶段 1–3 未完成不得启动影响核心安全的事项。
- 协议行为与白皮书一致：不支持的 MQTT 特性有明确可预测的拒绝/降级，不出现静默挂起。
- 具备基础 CI、指标/健康检查与一致性测试套件；可选联邦仅为显式启用的实验能力。
- 文档与实现同步，三语 README/白皮书/计划保持一致。

## 4. 跨阶段依赖与风险

- **阶段依赖**：阶段 1 的证书解析、三层绑定与实例状态重构是阶段 2 委托令牌/重新认证的前置；阶段 2 的委托策略字段依赖阶段 1 的证书扩展 schema；阶段 3 的跨 Broker Space 隔离依赖阶段 1 的 Space 边界定义。
- **兼容性**：现有证书可能未携带 ACL 扩展，阶段 1 应保留“缺省时默认订阅 `{T}/#`”的兼容行为；ACL 扩展 schema 需要版本号与迁移说明。
- **安全回归**：收紧 MQTT 接入链路 TLS 校验前需提供部署配置示例，避免现有环境升级后不可用（SpaceService HTTP 接口保持开放注册，不引入鉴权变更）。
- **性能**：跨 Broker 定向路由与文件热刷新需补充并发/压力测试，避免广播风暴和频繁 HAProxy reload。
- **非目标提醒**：不实现公共 Broker/Valkey 托管、不提供公共 SLA、不支持所有权转移/密钥恢复、不追求大规模物联网；这些不作为计划交付项。
