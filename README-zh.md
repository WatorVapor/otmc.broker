# otmc.broker

OTMC MQTT 5 broker 部署：一个运行在 HAProxy 和内部 TLS nginx 之后的 Node.js broker，使用三节点 Valkey 集群进行服务发现和跨 broker 发布/订阅。另一个 Dashboard 栈负责签发客户端证书并提供浏览器 UI，`WebSocket_Gate` 则把浏览器的 MQTT-over-WebSocket 连接桥接到 broker 后端。

## 架构

### 数据路径

```mermaid
flowchart TD
    C[客户端 TCP<br/>mTLS 证书链] -->|MQTT 5 TCP :8883| H[HAProxy 网关]

    H -->|Lua DHT 路由<br/>证书哈希距离| NA[Nginx Broker :18883<br/>TLS + mTLS]
    H -->|Lua DHT 路由<br/>证书哈希距离| NB[Nginx Broker :18883<br/>TLS + mTLS]

    C2[浏览器 WebSocket<br/>auth token + 证书子协议] -->|WSS :11443| WG[WebSocket Gate nginx]
    WG -->|UDS websocket.mqtt.sock| WSB[WebSocketToBroker]
    WSB -->|Node.js DHT 路由<br/>证书哈希距离| NA
    WSB -->|Node.js DHT 路由<br/>证书哈希距离| NB

    NA -->|UDS /var/run/otmc/mqtt.sock| BA[Node.js Broker A]
    NB -->|UDS /var/run/otmc/mqtt.sock| BB[Node.js Broker B]

    BA -.->|QoS 0 本地投递| SA[本地订阅者]
    BB -.->|QoS 0 本地投递| SB[本地订阅者]

    BA <-->|endpoint 通告 + pub/sub| V[(Valkey 集群<br/>3 节点，TLS 1.3)]
    BB <-->|endpoint 通告 + pub/sub| V
    V -->|endpoints| D[dynamic-backend]
    D -->|写入 cfg + HUP| H

    DB[浏览器 UI<br/>Dashboard/www] -->|HTTPS/HTTP3 :10443| DN[Dashboard nginx]
    DN -->|/api/v1/space/*| SS[SpaceService<br/>space.api.sock]
```

核心服务使用 `network_mode: host`，因此上述端口是主机端口，而不是发布的容器端口。

### 组件

| 路径 | 角色 | 状态 |
| --- | --- | --- |
| `Nodejs_Broker/` | 真正的 MQTT 5 服务器；直接解析 `mqtt-packet` 包，支持 certchain AUTH、ACL、UNSUBSCRIBE、跨 broker pub/sub | 活跃 |
| `HAProxy_Gate/` | `:8883` 上的公开 mTLS 入口、证书哈希路由、后端重载 | 活跃 |
| `Nginx_Broker/` | 到 broker UDS 的内部 TLS endpoint `:18883` | 活跃 |
| `ValKey-Cluster/` | 用于发现和 pub/sub 的三套按主机区分的 Valkey 部署 | 活跃 |
| `Dashboard/` | `:10443` 上的静态浏览器 UI 加 OpenSSL 签名 API | 活跃 |
| `WebSocket_Gate/` | 带 token/证书校验和证书哈希后端选择的 WebSocket-to-MQTT 桥接 | 活跃 |
| `CXX_Broker/` | C++26/`async_mqtt` 原型 | 原型，未纳入 compose |
| `OutTest/client_mtls/` | 端到端参考/测试 MQTT 客户端 | 参考 |

## 仓库布局

```text
Nodejs_Broker/                 MQTT 5 broker 进程、UDS 监听器、pub/sub 桥接
HAProxy_Gate/                  HAProxy 配置、Lua 路由、动态后端同步
Nginx_Broker/                   到 broker UDS 的 TLS stream 代理
ValKey-Cluster/                按主机区分的 Valkey TLS 集群部署
Dashboard/                     nginx + 静态 www + SpaceService
WebSocket_Gate/                WebSocket 桥接 + nginx 网关
OutTest/client_mtls/           mTLS MQTT 参考/测试客户端
CXX_Broker/                    C++26 原型
docker-compose.yml             核心入口栈
AGENTS.md                      面向编码代理的运维说明
```

根目录没有 `package.json` 或 workspace。每个服务都是自己的 package，并带有被忽略的 `package-lock.json`。

## 快速开始

### 先决条件

- Docker 与 Compose。
- 主机上的 `/opt/otmc-deploy/otmc.secret/broker/` 下存在证书。它们会挂载到容器内的 `/usr/local/etc/certs/`。
- 可访问的 Valkey 集群节点。`Nodejs_Broker/index.mjs` 在开始监听之前会连接 Valkey 并订阅跨 broker 通道；没有集群时 broker 会退出。
- broker 主机上存在带全局 IPv6 地址的 `tailscale0` 接口。`Nodejs_Broker/config.mjs` 从中推导 `config.mqtt.host`；如果接口不存在，通告的 host 为 `undefined`。
- 主机上通常没有安装 Node.js。请使用 `run.x.bash` 辅助脚本，它会启动一个带有所需挂载的 `node:26` 容器。

### 1. 启动核心入口

```bash
docker compose up -d --build --no-deps haproxy-gate mqtt-broker-terminator
```

使用 `--no-deps`。`haproxy-gate` 声明了 `depends_on: mqtt-broker-nodejs`，而提交的 `mqtt-broker-nodejs` 服务直接运行 `node ./index.mjs` 而不执行 `npm install`，因此在干净检出中会因为缺少 `node_modules` 而退出。不要运行裸的 `docker compose up -d`：它还会启动损坏的 `mqtt-broker-nodejs`、`haproxy-syncbackend` 以及过时的 `valkey` 服务。

### 2. 启动 broker

```bash
cd Nodejs_Broker
./run.x.bash       # 交互式 node:26 shell
npm install        # 仅首次运行
node index.mjs
```

该辅助脚本会挂载全部四个证书目录和 `/dev/shm/otmc`。`index.mjs` 监听 `/var/run/otmc/mqtt.sock`（主机：`/dev/shm/otmc/mqtt.sock`），向 Valkey 通告 endpoint，并订阅跨 broker pub/sub 通道。

### 3. 启动动态后端发现

干净检出中只有 `HAProxy_Gate/backends/empty.cfg`。在 broker 向 Valkey 通告自身并且 `dynamic-backend` 写入 cfg 文件之前，HAProxy 没有 `mqtt_backend_*` 目标。

```bash
cd HAProxy_Gate/dynamic-backend
./run.x.bash       # 交互式 node:26 shell
npm install        # 仅首次运行
node index.mjs
```

该辅助脚本会挂载 `/var/run/docker.sock` 和 `/usr/bin/docker`；进程在写入新的后端文件后需要运行 `docker kill -s HUP otmc-haproxy` 来重载 HAProxy。compose 的 `haproxy-syncbackend` 服务没有 Docker socket 或 CLI，因此无法重载 HAProxy。

### 4. 启动 Dashboard 栈

```bash
docker compose -f Dashboard/docker-compose.yml up -d
```

该 compose 栈定义了 `dash-nginx` 和 `dash-space`（SpaceService）。nginx 通过 HTTPS 和 HTTP/3 在 `:10443` 上提供 `Dashboard/www`，并将 `/api/v1/space/*` 代理到 `space.api.sock`。`dash-space` 以读写方式挂载 `client_cert`（因此 `openssl` 可以更新 CA serial 文件），并在首次启动且缺少 `node_modules/express` 时执行 `npm install --omit=dev`，然后启动 `node ./server.mjs`。交互式开发仍可使用辅助脚本：

```bash
cd Dashboard/SpaceService
./run.x.bash       # 交互式 node:26 shell
npm install        # 仅首次运行
npm run dev
```

该辅助脚本还会把 `/dev/shm/otmc-dashboard` 挂载到 `/var/run/otmc`。

### 5. 启动 WebSocket_Gate（可选）

```bash
docker compose up -d --build --no-deps websocket-to-broker websocket-nginx-gate
```

`WebSocket_Gate` 不是独立的 compose 栈；这两个服务都在根目录的 `docker-compose.yml` 中。这会启动 `websocket-to-broker` 和 `websocket-nginx-gate`。nginx 网关监听 `:11443`（TLS、HTTP/2），并把 WebSocket 升级请求代理到 `/var/run/otmc/websocket.mqtt.sock`。`websocket-to-broker` 在启动时以只读方式读取 `HAProxy_Gate/backends`，因此 `dynamic-backend` 添加新后端后需要重启它。交互式 shell：

```bash
cd WebSocket_Gate/WebSocketToBroker
./run.x.bash
npm install
node server.mjs
```

### 验证命令

所有 compose 文件都可以解析：

```bash
docker compose config -q
docker compose -f Dashboard/docker-compose.yml config -q
```

`Nodejs_Broker`、`HAProxy_Gate/dynamic-backend` 和 `Dashboard/SpaceService` 拥有 `node:test` 测试套件。请在 `node:26` 中通过 `./run.test.bash` 或在包目录内运行 `npm test` 执行。它们使用 `--experimental-test-module-mocks`，并 mock 证书、Valkey、HAProxy、socket 和 `openssl`（SpaceService 还包含一个真实 `openssl` 端到端用例，在缺少 `openssl` 时自动跳过）。其他包的 `npm test` 脚本故意以退出码 1 结束。没有 lint、类型检查或 CI。

## 认证

TLS 客户端证书在 `HAProxy_Gate` 终止，但它们不是唯一的认证步骤。MQTT 客户端还必须完成 MQTT 5 增强认证：

1. 客户端通过 mTLS 连接到 `:8883`。
2. Broker 对 `CONNECT` 响应 `AUTH` 原因码 `0x18`、方法 `certchain` 和一个随机 challenge。
3. 客户端发送一个 `AUTH` 包，其 `authenticationData` 是 JSON：

   ```json
   {
     "cert": "-----BEGIN CERTIFICATE----- ...",
     "challenges": [
       {
         "data": { "challenge": "...", "timeStamp": "2026-11-04T..." },
         "signature": "base64 signature",
         "algorithm": "SHA256",
         "keyAddress": "base58(sha256(spki))"
       }
     ]
   }
   ```

4. Broker 将 `cert` 中的第一个 PEM 视为 leaf，使用配置的可信 root 和中间证书包以 root-first 方式重建链，要求存在受信任的自签名 root，验证有效期和每个链接，并要求最后一张证书就是传入的 leaf。
5. 对每个 challenge，broker 检查 `challenge` 是否匹配该客户端待处理的 challenge、时间戳是否在当前时间 5 分钟内，以及签名是否针对精确的 `JSON.stringify({challenge,timeStamp})` 字节有效。`keyAddress` 是对签名者证书 SPKI DER 做 SHA-256 后的 Base58。只有实际签署了 challenge 的密钥才会被视为签名者。待处理 challenge 为一次性：每次 `AUTH` 尝试（无论成功或失败）后都会消费，因此重放响应会被拒绝。

`OutTest/client_mtls/index.js` 和 `follower.js` 是当前的参考/测试客户端。`index.js` 硬编码 `mqtts://mqtt-edge.wator.xyz:8883`，并读取 `./server_cert/server-root.crt`、`./client_cert/client.space.chain.ca.crt` 和 `./client_cert/client-space-leaf.key`；`follower.js` 读取仓库中的 `client-follower-leaf.{crt,key}` 和 `server-root.crt`。使用 `OutTest/client_mtls/tc-lua_client_certs.bash` 在挂载主机证书目录的情况下运行它们。

### ACL

Broker 会在已验证的 root-first 证书链中明确识别 Space Top、Intermediate、Leaf 三张证书：Top 之上必须存在受信任父证书，CA/终端实体 BasicConstraints 必须与角色匹配，并重新校验 Top 签发 Intermediate、Intermediate 签发 Leaf。T/I/L 由这三张证书各自的 Base58 SHA-256 SPKI 哈希派生，无法提供该 `T→I→L` 绑定的证书链会被拒绝。Topic 是累积的：

```text
<h1>/#
<h1>/<h2>/#
<h1>/<h2>/<h3>/#
```

- 当 Space 顶级证书中没有写入证书 ACL 扩展，或扩展无法读取、格式错误、越出 `{T}` 命名空间时，Broker 使用默认 ceiling ACL
  `{ version: 1, type: "ceiling", namespace: "{T}", pub: ["{T}/{I}/{L}/#"], sub: ["{T}/#"] }`；
  发布权限仍受签名挑战决定的层级上限约束。
- 订阅必须匹配证书中的 `sub` 规则（没有可用扩展时默认为 `{T}/#`）。
- 最终生效的 ACL 在 CONNACK 中以 `userProperties.acl`（JSON）返回。

因此典型 topic 基于 Base58 公钥哈希，例如 `<space-hash>/<room-hash>/#`，而不是证书 subject 名称。

Setup 页面还会把 MQTT ACL 规则模板作为证书扩展 OID `1.3.6.1.4.1.99999.1.1`（UTF8 JSON）写入 Space 1st-Level CA 证书。`Dashboard/SpaceService` 会检测 CSR 中的该 OID，从基础扩展文件中移除同一个 OID，并使用 `-copy_extensions copy` 签名，从而把 CSR 扩展复制到签发的证书中。

Broker 在 `AUTH` 阶段从 Space Top 证书读取该扩展，校验 `version`、`type`、`namespace`、`pub`、`sub`，并按明确的 T/I/L 绑定展开 `{T}` / `{I}` / `{L}`（同时兼容旧的 `{{top}}` / `{{intermediate}}` / `{{leaf}}` 占位符）。`namespace` 必须等于 T，每条规则都必须位于 `{T}` 命名空间内。当扩展无法读取、格式畸形或越出 `{T}` 命名空间时，回退使用上面的默认 ACL。Broker 使用 `sub` 规则强制校验 `SUBSCRIBE`（未声明 `sub` 时默认 `{T}/#`），将 `pub` 规则与签名挑战决定的层级上限取交集来校验 `PUBLISH`，并在发布、订阅与本地投递时强制校验 `{T}` 命名空间边界，禁止跨 Space 投递；因此证书扩展只能收窄权限，不能放大权限。

## 路由与服务发现

- `HAProxy_Gate/haproxy.cfg` 在 `:::8883` 上终止客户端 mTLS，并运行 `tcp-request content lua.match_backend_by_dht`。
- `lua/mqtt_route.lua` 对呈现的每张证书（leaf 在前，然后是按发送顺序的链）的公钥做哈希，取**最后一个**哈希，并选择 XOR 距离最小的 `mqtt_backend_<nodeId>`。距离基于解码后的完整 Base58 哈希值计算。
- `Nodejs_Broker/redis_config.mjs` 将 `nodeId` 推导为对 `internal_cert/internal-server.crt` 的 SPKI PEM 做 SHA-256 后的 Base58。同一个值也是 HAProxy 后端后缀和 Valkey key 后缀。
- `Nodejs_Broker/config.mjs` 将 `config.mqtt`（`host`、`port`）通告到 Valkey。`HAProxy_Gate/dynamic-backend/` 读取这些记录，写入 `HAProxy_Gate/backends/mqtt_backend_<nodeId>.cfg`，然后重载 HAProxy。
- HAProxy 后端文件是事实来源。通过运行时 API（`socat ... add backend/server`）添加的后端会在下一次重载时丢失。

### WebSocket_Gate 路由

`WebSocket_Gate` 实现了 `Dashboard/www` 使用的浏览器 `Sec-WebSocket-Protocol` 认证格式：

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

- `CertAuth.mjs` 解析 `auth.<base64url(json)>` 和 `cert-<label>.<base64url(der)>` 子协议。token 包含 `alg: ECDSA-P384-SHA384`、`ts`、`cid`、`payload`（`<cid>|<ts>`）、`sig` 和 DER 链。
- 它使用 `client_cert/client-root.crt` 和 `client_cert/ca_inter_bundle.crt` 中的信任锚重建链，检查证书有效期和链接，验证针对 `payload` 的 ECDSA P-384/SHA-384 签名，并拒绝与当前时间相差超过五分钟的时间戳。已接受的 token 会记录在有界的进程内重放缓存中直到其时间戳窗口过期，因此同一 token 无法在同一进程中再次使用。
- `calculateMqttBackendId()` 对最上级非自签中间证书的 SPKI DER 做 SHA-256 并 Base58 编码；它使用认证返回的证书链，而不是未校验的证书子协议。
- `MqttBackEnd.mjs` 在启动时读取 `/usr/local/etc/haproxy/backends` 中的所有 `mqtt_backend_*.cfg` 文件，并选择解码后的完整 Base58 哈希 XOR 距离最小的后端。
- `MqttProxy.mjs` 与所选后端的第一个 `server` 条目建立 TCP/TLS 连接，并在两个方向上转发原始 WebSocket 二进制帧。对于 TLS 后端，它使用配置的 CA 校验证书链，并检查对端证书推导出的 nodeId 是否与后端后缀匹配；只有在显式配置 `verify none` 时才关闭校验。

### 跨 broker 投递

`Nodejs_Broker` 现在使用 Valkey pub/sub 在多个 broker 进程之间分发消息：

- 发布成功后，`client_session.mjs` 先转发给本地订阅者，并向 `otmc:broker:message:forward` 发布一个信封，包含 topic、base64 payload、QoS、retain/dup 标志和来源 `nodeId`。
- 每个 broker 都订阅该通道。broker 会忽略自己 `nodeId` 的回声，并使用 `ClientTopic`/`ClientCollector` 以 QoS 0 投递给本地订阅者。
- 订阅、取消订阅和断开事件发布到 `otmc:broker:subscription:update`。Broker 维护一个 `remoteSubscriptions` 注册表（带通配符匹配辅助函数）用于检查或未来的定向路由；当前投递会把每条消息广播给所有 broker，由每个 broker 在本地过滤。
- Broker 仍然没有 retained 消息、持久化、will 或离线会话。转发的发布始终以 QoS 0 发出。

## Valkey

生产使用 `ValKey-Cluster/` 下的三套按主机区分的部署，而不是根 compose 中的 `valkey` 服务。每套部署面向不同主机（三者都使用 `container_name: valkey-dts`）。

使用 `ValKey-Cluster/REDAME.MD`（文件名拼写错误）中的 `valkey-cli --cluster create` 命令一次性创建集群。每个节点的 `cluster-announce-hostname` 必须与其目录/域名匹配。节点只在 `6379` 上提供 TLS（`port 0`），使用 TLS 1.3 和客户端证书。

Broker 和 dynamic-backend 使用的 key 和 channel：

| Key / channel | 用途 | TTL / 刷新 |
| --- | --- | --- |
| `otmc:broker:store:endpoints` | 已通告 broker endpoint 列表，按 `host:port` 去重 | 24 小时 / 100 秒 |
| `otmc:broker:store:endpoint:<nodeId>` | 每节点 endpoint 详情和客户端数量 | 60 秒 / 10 秒 |
| `otmc:broker:endpoint:update` | 由 `dynamic-backend` 消费的 pub/sub 通知 | 每次 10 秒刷新时 |
| `otmc:broker:subscription:update` | pub/sub 订阅/取消订阅/断开事件 | 每个事件发生时 |
| `otmc:broker:message:forward` | pub/sub 跨 broker 消息分发 | 每次发布时 |

根 compose 的 `valkey` 服务已过时：其 bind 源 `./valkey/valkey.conf` 是一个目录，因此无法按配置启动。

## 配置与密钥

- 服务从 `/usr/local/etc/certs/{client_cert,server_cert,internal_cert,valkey-cluster}` 下的绝对路径读取证书。在主机上，这些来自 `/opt/otmc-deploy/otmc.secret/broker/...`。
- Dashboard nginx 还需要 `/watorvapor/ecdsa-cert/certbot/etc` 用于 `wator.xyz`。
- `Nodejs_Broker/config.mjs` 通过 `os.networkInterfaces()` 从 `tailscale0` 的全局 IPv6 地址推导 `config.mqtt.host`，使用端口 `18883`，并硬编码 Valkey DNS 名称和 TLS 选项（包括 `insecure: true` / `rejectUnauthorized: false`）。它同时定义了 Glide 风格的 `config.valkey`（目前未被 `redis_config.mjs` 使用）和实际使用的 node-redis `config.redis` 集群配置。没有环境变量覆盖。
- `HAProxy_Gate/dynamic-backend/config.mjs` 硬编码相同的 Valkey 主机/TLS，以及 HAProxy 的管理 socket 和后端路径。
- `WebSocket_Gate/WebSocketToBroker` 硬编码 `/usr/local/etc/certs/client_cert` 信任锚、`/usr/local/etc/haproxy/backends` 和 UDS `/var/run/otmc/websocket.mqtt.sock`。`OTMC_DUMP_CERTS=1` 启用详细证书转储。
- `Dashboard/SpaceService` 硬编码 `/usr/local/etc/certs/client_cert` 和 `/var/run/otmc`；签名接口开放任何人注册 Space，通过 PoW 防滥用（不需要 Bearer Token）。
- `config.mqtt` 地址是其他节点在 `:18883` 上拨号的目标，因此必须能从其他节点访问。

## Dashboard

### 静态 UI (`Dashboard/www`)

`Dashboard/www` 是已部署的 UI，也是事实来源。它由 nginx 直接提供；没有 Vite 构建步骤。页面是使用 CDN 上 Vue 和 Ant Design Vue 的手写独立 HTML：

- `www/index.html` — MQTT-over-WebSocket dashboard。
- `www/setup/index.html` — 角色选择。
- `www/setup/browser/{leader,follower}/index.html`
- `www/setup/edge/{leader,follower}/index.html`

`www/setup/browser/leader/` 将 CSR POST 到 `POST /api/v1/space/sign/client/space-1st-level`。它在浏览器内生成密钥和 CSR，包括 Space 1st-Level CA 的 MQTT ACL 扩展。Edge leader 页面使用 `-addext` 和 `-copy_extensions copy` 生成 `openssl` 命令。其他 setup 页面在本地生成密钥和 CSR，follower 页面可以将 leaf 和链导入 IndexedDB。

主 dashboard 默认连接到 `wss://mqtt-browser.wator.xyz/mqtt`。连接之前，它从 IndexedDB（优先 leader 存储，然后 follower 存储）读取三张证书和一个不可导出的 leaf key，并添加以下子协议：

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

token 是 JSON，包含 `v`、`alg: ECDSA-P384-SHA384`、`ts`、`cid`、`payload`（`<cid>|<ts>`）、`sig`（base64url 原始 ECDSA 签名）和 `chain`（DER 证书 leaf → 2 级 CA → 1 级 CA）。每次连接都会重新签署 `<clientId>|<timestamp>`。Dashboard 还通过用 leaf key 签署 `JSON.stringify({challenge,timeStamp})` 来处理 broker 的 MQTT 5 `certchain` AUTH challenge。

`WebSocket_Gate` 实现了该 token 格式，并把连接路由到选定的 broker 后端。它的 nginx 网关监听 `:11443`；默认 dashboard URL 不带端口，依赖外部 DNS/反向代理映射。

### 签名 API (`Dashboard/SpaceService`)

`SpaceService/server.mjs` 监听 `/var/run/otmc/space.api.sock`；在 dashboard 辅助脚本中，这是主机上的 `/dev/shm/otmc-dashboard`。Dashboard nginx 在剥离 `/api/v1/space` 后将 `/api/v1/space/*` 代理到它。

- 只存在 `space-1st-level` profile（用 `client-broker-inter` 签发 Space Top CA）。Intermediate/Leaf 证书由 Space 所有者自持的上级 CA 私钥在本地签发，不经 SpaceService 代签。
- CSR CN 必须匹配 `^OTMC-Client_Intermediate_4_Space_1st_level_Cert$`。
- 它使用 `client_cert/client-broker-inter.{crt,key}` 和 `client-space-top.{ext,srl}` 签名。
- 如果 CSR 包含 MQTT ACL OID `1.3.6.1.4.1.99999.1.1`，它会从基础扩展文件中移除该 OID，并向 `openssl` 传递 `-copy_extensions copy`。
- 服务内部真实路由是 `/sign/client/space-1st-level`。
- `GET /pow/challenge` 在内存中签发一次性、5 分钟有效的 SHA-256 工作量证明挑战（默认 18 个前导零位，上限 10,000 条）。签名请求必须携带 `pow: { challenge, nonce }`，且 `SHA-256("<challenge>:<nonce>")` 至少具有 `difficulty` 个前导零位；浏览器 leader 安装页面会自动完成计算。
- 每个请求的工作目录以 CSR 的 SHA-256 命名，临时 CSR/证书/扩展文件随后会被删除。
- HTTP API 设计上不做鉴权（`authenticateBearer` 与 `SIGN_TOKEN` 已删除）：任何人都可以创建 Space，由 PoW 防止滥用。

## 已知限制

Broker 进程：

- 仅以 QoS 0 投递。CONNACK 声明 `maximumQoS: 0`；QoS 1/2 的 SUBSCRIBE 授予 QoS 0，QoS 1/2 的 PUBLISH 以 QoS 0 转发，并完成 `PUBACK`/`PUBREC` 与 `PUBREL`/`PUBCOMP` 握手，避免客户端挂起。
- 不支持 retained 消息、will、持久化和离线会话。CONNACK 声明 `retainAvailable: false`；携带 will 的 CONNECT 会被拒绝，带 retain 标志的 PUBLISH 不会转发（QoS 1/2 返回失败的 PUBACK/PUBREC 并附带原因字符串 `Retain is not supported`，QoS 0 直接丢弃）。支持 `UNSUBSCRIBE`，返回 `UNSUBACK` 原因码 `0x00`（成功）或 `0x11`（不存在订阅）。
- `ClientSession` 创建 parser 时设置了 `protocolVersion: 5`，AUTH 包可以正常解析。
- `ClientTopic.getSubscriptions()` 在存在精确 topic 订阅者时只返回这些订阅者，因此在这种情况下通配符订阅者会漏掉消息。重叠的通配符模式可能导致重复投递，较短的精确订阅会被当作前缀匹配。跨 broker 投递也使用同一方法，但在写入前会按客户端 ID 去重。
- `ClientAcl`、`ClientTopic` 和 `ClientCollector` 将状态存储在模块级映射中。不同实例会共享它。
- `ClientSession.delete()` 会捕获清理错误并记录日志，因此清理失败不再从 socket close handler 抛出。
- `RedisConfig.getConfig()` 是占位实现，周期性的 endpoint 刷新定时器在关闭时不会被清除。
- 跨 broker 投递会把每条消息广播给所有 broker；`remoteSubscriptions` 注册表不用于定向路由。

HAProxy：

- `dynamic-backend` 只添加后端。`deleteBackend()` 存在但从未被调用。已退役节点会保留其 `mqtt_backend_*.cfg`，并在文件被删除且 HAProxy 重载之前继续作为路由候选。已存在于 HAProxy 中的 nodeId 会被跳过，因此同一节点的 endpoint 地址变化不会写入其 cfg。
- `mqtt_route.lua` 的 `REDIS_HOST`/`REDIS_PORT` 常量（`127.0.0.1:16379`）未使用且过时。路由只看到当前位于 `core.backends` 中的后端。
- 生成的后端文件被 `HAProxy_Gate/backends/.gitignore` 忽略。绝不要提交它们；只保留 `empty.cfg`。
- `haproxy-syncbackend` compose 服务无法重载 HAProxy，因为它没有 Docker socket 或 CLI。
- `backend_redis.mjs` 和 `pubsub_redis.mjs` 各自创建自己的 Valkey 集群连接，并且都订阅 `otmc:broker:endpoint:update`，因此每次 endpoint 更新会导致两次 Redis 读取；只有 `pubsub_redis.mjs` 的回调会执行 HAProxy 同步。

WebSocket_Gate：

- 后端 cfg 文件只在模块导入时读取一次；`dynamic-backend` 添加后端后需要重启桥接。如果不存在任何 `mqtt_backend_*.cfg`（干净检出只有 `empty.cfg`），启动会抛出错误，因此桥接需要至少发现一个后端才能启动。
- `CertAuth.mjs` 中的重放缓存是进程内内存状态；重启桥接会清空它，多个桥接进程之间也不共享。
- `server.mjs` 包含一个未使用的 `isValidToken()` 检查 `your-secret-token`；真正的认证是 `auth.`/`cert-*` 子协议校验。
- 其 `npm test` 脚本以退出码 1 结束。

Dashboard / SpaceService：

- PoW challenge 存储在进程内内存映射中；重启会丢弃未完成的 challenge，多个 SpaceService 进程之间也不会共享。
- 注册按设计为无 Bearer 认证的开放注册，PoW 是防滥用机制；PoW challenge 保存在进程内存中（见上一条）。
- `npm run dev` 和 `server.mjs` 在监听前删除 socket 路径；进程崩溃可能留下陈旧 socket 直到下次启动。
- nginx 容器需要主机上存在 `/watorvapor/ecdsa-cert/certbot/etc`。
- `Dashboard/www` 已提交并直接提供服务；没有构建步骤。

测试：

- `Nodejs_Broker/test/index.mjs` 只是 UDS 冒烟测试。它连接 `mqtt+unix:///var/run/otmc/mqtt.sock` 时不进行 `certchain` AUTH 交换，因此永远不会到达成功的 CONNACK。
- `Nodejs_Broker/test` 和 `OutTest/client_mtls` 下的手动冒烟/参考客户端有自己的 `package.json`；运行它们前先在那里执行 `npm install`。
- `Nodejs_Broker/test/README.md`、`HAProxy_Gate/dynamic-backend/test/README.md` 和 `Dashboard/SpaceService/test/README.md` 记录了被 mock 的模块以及测试锁定的行为。

## 原型与计划工作

### `CXX_Broker`

一个使用 `async_mqtt`、Boost.Asio 和 Clang modules 的 C++26 MQTT 服务器。它不由 compose 启动。它需要 CMake `4.2.0`（使用 `ubuntu:26.04` 构建镜像）、Boost，并从 GitHub 获取 `async_mqtt` 10.3.0：

```bash
cmake -S CXX_Broker -B build
cmake --build build -j
```

二进制监听硬编码的 `/dev/shm/mqtt/async_mqtt_broker.sock`。`main()` 不接受参数，因此 `entrypoint.bash` 中的 `--socket` 标志会被忽略。根 `build/` 是被忽略的 CMake/FetchContent 树；不要将其视为仓库源代码。

## 许可证

Peaceful MIT License（PML）。见 `LICENSE`。
